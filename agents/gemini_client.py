import os
import json
import time
import logging
from datetime import date
from typing import Dict, List, Optional, Any
import httpx

from agents.config import (
    GEMINI_API_KEY,
    GEMINI_MODEL,
    GEMINI_MIN_INTERVAL,
    GEMINI_DAILY_BUDGET,
    GEMINI_USAGE_FILE
)

logger = logging.getLogger("gemini_client")


class QuotaExceededError(Exception):
    """Günlük Gemini API istek kotası dolduğunda fırlatılır."""
    pass


class GeminiClient:
    """
    Google Gemini REST API İstemcisi:

    Özellikler:
      - REST API Entegrasyonu: Google AI Studio generativelanguage v1beta API ile doğrudan haberleşir.
      - Yapılandırılmış Çıktı Uyarlaması (_adapt_schema): JSON Schema / GBNF nesnelerini
        Gemini responseSchema OpenAPI alt kümesine dönüştürür.
      - Hız Sınırlayıcı (_enforce_rate_limit): Dakikalık 15 RPM limitine takılmamak için
        istekler arasına minimum bekleme süresi (GEMINI_MIN_INTERVAL, varsayılan 4.5 sn) koyar.
      - Günlük Kota Bütçesi (_check_budget): Önizleme modellerinin günlük kotasını (RPD)
        aşmamak için GEMINI_USAGE_FILE üzerinden çağrı sayısını kalıcı olarak takip eder.
      - Üstel Geri Çekilme (Exponential Backoff): 429 veya 503 HTTP durum kodlarında
        artan aralıklarla otomatik yeniden dener.
    """

    def __init__(
        self,
        api_key: Optional[str] = None,
        model: Optional[str] = None,
        min_interval: Optional[float] = None,
        daily_budget: Optional[int] = None,
        usage_file: Optional[str] = None,
        timeout: float = 30.0
    ):
        """
        GeminiClient başlatıcı.

        Argümanlar:
            api_key: Google AI Studio API anahtarı (varsayılan: GEMINI_API_KEY).
            model: Kullanılacak Gemini model adı (varsayılan: GEMINI_MODEL).
            min_interval: İstekler arasındaki minimum saniye bekleme süresi (RPM koruması).
            daily_budget: Günlük maksimum izin verilen istek adedi (RPD koruması).
            usage_file: Günlük istek sayaçlarının saklandığı JSON dosya yolu.
            timeout: HTTP istek zaman aşımı (saniye).
        """
        self.api_key = api_key or GEMINI_API_KEY
        self.model = model or GEMINI_MODEL
        self.min_interval = min_interval if min_interval is not None else GEMINI_MIN_INTERVAL
        self.daily_budget = daily_budget if daily_budget is not None else GEMINI_DAILY_BUDGET
        self.usage_file = usage_file or GEMINI_USAGE_FILE
        self.timeout = timeout
        self._last_request_time: float = 0.0

        if not self.api_key:
            logger.warning("[GEMINI] GEMINI_API_KEY tanımlı değil; Gemini çağrıları başarısız olabilir.")

    def _get_usage(self) -> dict:
        today_str = date.today().isoformat()
        if os.path.exists(self.usage_file):
            try:
                with open(self.usage_file, "r", encoding="utf-8") as f:
                    data = json.load(f)
                    if data.get("date") == today_str:
                        return data
            except Exception as e:
                logger.warning(f"[GEMINI] Kullanım dosyası okunamadı: {e}")

        # Yeni gün veya dosya yok
        return {
            "date": today_str,
            "requests_today": 0,
            "daily_budget": self.daily_budget,
            "total_tokens_today": 0,
            "rate_limit_errors_today": 0
        }

    def _record_usage(self, increment_req: int = 1, tokens: int = 0, is_429: bool = False):
        try:
            os.makedirs(os.path.dirname(self.usage_file) or ".", exist_ok=True)
            usage = self._get_usage()
            usage["requests_today"] += increment_req
            usage["total_tokens_today"] += tokens
            if is_429:
                usage["rate_limit_errors_today"] = usage.get("rate_limit_errors_today", 0) + 1

            with open(self.usage_file, "w", encoding="utf-8") as f:
                json.dump(usage, f, ensure_ascii=False, indent=2)
        except Exception as e:
            logger.warning(f"[GEMINI] Kullanım kaydedilemedi: {e}")

    def _enforce_rate_limit(self):
        """Dakikalık limitin (15 RPM) altında kalmak için istekler arası minimum bekleme uygular."""
        now = time.time()
        elapsed = now - self._last_request_time
        if elapsed < self.min_interval:
            sleep_time = self.min_interval - elapsed
            time.sleep(sleep_time)

    def _check_budget(self):
        usage = self._get_usage()
        if usage["requests_today"] >= self.daily_budget:
            raise QuotaExceededError(
                f"Gemini günlük bütçe limitine ulaşıldı: {usage['requests_today']}/{self.daily_budget} istek."
            )

    def _adapt_schema(self, schema: dict) -> dict:
        """
        Standart JSON / GBNF şemasını Gemini REST API'nin beklediği OpenAPI Schema alt kümesine dönüştürür.
        'maxLength' gibi Gemini tarafından desteklenmeyen anahtarları ayıklar; 'type', 'properties',
        'enum' ve 'required' alanlarını özyinelemeli olarak korur.
        """
        if not schema or not isinstance(schema, dict):
            return {"type": "object"}

        adapted = {}
        stype = schema.get("type", "object")
        adapted["type"] = stype

        if "description" in schema:
            adapted["description"] = schema["description"]

        if "enum" in schema:
            adapted["enum"] = schema["enum"]

        if stype == "object" and "properties" in schema:
            adapted["properties"] = {}
            for prop_name, prop_spec in schema["properties"].items():
                if isinstance(prop_spec, dict):
                    prop_adapted = self._adapt_schema(prop_spec)
                    # Gemini OpenAPI string'de maxLength yerine description tercih eder
                    if "maxLength" in prop_spec and "maxLength" in prop_adapted:
                        prop_adapted.pop("maxLength", None)
                    adapted["properties"][prop_name] = prop_adapted

        if "required" in schema and isinstance(schema["required"], list):
            adapted["required"] = schema["required"]

        return adapted

    def _prepare_contents(self, messages: List[dict]) -> tuple:
        """
        OpenAI/Ollama biçimli sohbet mesajlarını (role: system/user/assistant) Gemini API'nin
        systemInstruction ve ardışık tek-sıra contents yapısına dönüştürür. Peş peşe gelen
        aynı rollü mesajları birleştirir ve konuşmanın 'user' rolüyle başlamasını sağlar.
        """
        system_text = ""
        contents = []

        for m in messages:
            role = m.get("role", "user")
            content = m.get("content", "")

            if role == "system":
                system_text = f"{system_text}\n{content}".strip() if system_text else content
            elif role in ("assistant", "model"):
                contents.append({"role": "model", "parts": [{"text": str(content)}]})
            else:  # user
                contents.append({"role": "user", "parts": [{"text": str(content)}]})

        # Gemini requires alternating user/model turns starting with user
        merged_contents = []
        for c in contents:
            if not merged_contents:
                if c["role"] != "user":
                    merged_contents.append({"role": "user", "parts": [{"text": "Başlangıç bağlamı."}]})
                merged_contents.append(c)
            else:
                last = merged_contents[-1]
                if last["role"] == c["role"]:
                    # Aynı rolden peş peşe mesaj gelirse birleştir
                    last["parts"].extend(c["parts"])
                else:
                    merged_contents.append(c)

        system_instruction = {"parts": [{"text": system_text}]} if system_text else None
        return system_instruction, merged_contents

    def call(self, messages: List[dict], schema: Optional[dict] = None) -> Optional[dict]:
        """
        Gemini REST API generateContent uç noktasına istek gönderir.

        Özellikler:
          - Günlük istek kotasını kontrol eder (_check_budget).
          - Minimum istek aralığını garanti eder (_enforce_rate_limit).
          - Şema tanımlıysa 'responseMimeType: application/json' ve 'responseSchema' uygular.
          - 429 / 503 HTTP hatalarında üstel geri çekilme (exponential backoff) uygular.
          - Çıktı JSON ayrıştırılır ve sözlük (dict) olarak döndürülür; hata durumunda None döner.
        """
        if not self.api_key:
            logger.error("[GEMINI] GEMINI_API_KEY eksik, çağrı yapılamıyor.")
            return None

        self._check_budget()
        self._enforce_rate_limit()

        system_inst, contents = self._prepare_contents(messages)
        adapted_schema = self._adapt_schema(schema) if schema else None

        gen_config = {
            "responseMimeType": "application/json",
            "temperature": 0.1,
            "thinkingConfig": {"thinkingBudget": 0}
        }
        if adapted_schema:
            gen_config["responseSchema"] = adapted_schema

        payload = {
            "contents": contents,
            "generationConfig": gen_config
        }
        if system_inst:
            payload["systemInstruction"] = system_inst

        url = f"https://generativelanguage.googleapis.com/v1beta/models/{self.model}:generateContent?key={self.api_key}"

        max_retries = 2
        backoff = 3.0

        for attempt in range(1, max_retries + 1):
            try:
                self._last_request_time = time.time()
                with httpx.Client(timeout=self.timeout) as client:
                    resp = client.post(url, json=payload)

                if resp.status_code == 200:
                    res_json = resp.json()
                    tokens = res_json.get("usageMetadata", {}).get("totalTokenCount", 0)
                    self._record_usage(increment_req=1, tokens=tokens, is_429=False)

                    parts = res_json.get("candidates", [{}])[0].get("content", {}).get("parts", [])
                    if not parts:
                        logger.warning("[GEMINI] Yanıtta parts bulunamadı.")
                        return None

                    text = parts[0].get("text", "").strip()
                    # Markdown kod bloğu temizleme
                    if text.startswith("```"):
                        text = text.strip("`")
                        if text.lower().startswith("json"):
                            text = text[4:].strip()

                    try:
                        return json.loads(text)
                    except json.JSONDecodeError as je:
                        logger.warning(f"[GEMINI] JSON ayrıştırma hatası: {je} (Metin: {text[:100]})")
                        return None

                elif resp.status_code in (429, 503, 500, 502):
                    is_429 = (resp.status_code == 429)
                    self._record_usage(increment_req=0, tokens=0, is_429=is_429)
                    logger.warning(
                        f"[GEMINI] HTTP {resp.status_code} ({'Kota/Hız sınırı' if is_429 else 'Sunucu meşgul'}), "
                        f"{backoff:.1f}s bekleniyor (Deneme {attempt}/{max_retries})..."
                    )
                    time.sleep(backoff)
                    backoff *= 2.0
                else:
                    logger.error(f"[GEMINI] HTTP {resp.status_code} hatası: {resp.text[:200]}")
                    return None

            except Exception as exc:
                logger.warning(f"[GEMINI] İstek hatası: {type(exc).__name__}: {exc} (Deneme {attempt}/{max_retries})")
                time.sleep(backoff)
                backoff *= 2.0

        logger.error("[GEMINI] Maksimum yeniden deneme sayısına ulaşıldı, çağrı başarısız.")
        return None
