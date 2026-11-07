import json
import time
import logging
from typing import Dict, List, Tuple, Optional, Any
import httpx

from agents.config import (
    OLLAMA_BASE_URL,
    OLLAMA_MODEL,
    LLM_TIMEOUT,
    LLM_KEEP_ALIVE,
    LLM_NUM_CTX,
    LLM_NUM_PREDICT,
    LLM_NUM_THREAD,
    LLM_TEMPERATURE,
    LLM_THINKING,
    AGENT_MAX_STEPS,
    LLM_PROVIDER
)
from agents.gemini_client import GeminiClient
from agents.tools import AgentTool
from agents.models import ToolCallRecord, ReActStepRecord, WindowStats
from agents.state import system_state
from agents.security import sanitize_text

logger = logging.getLogger("agent_loop")


class AgentLoop:
    """
    Özel Yapılandırılmış ReAct (Reasoning & Acting) Döngüsü:

    Desteklenen Sağlayıcılar:
      - Ollama: format parametresi üzerinden GBNF JSON Schema kısıtlaması uygular.
      - Google Gemini: REST API üzerinden responseSchema OpenAPI kısıtlaması uygular (GeminiClient).

    Çalışma Prensibi:
      1. Adım Şeması: Her adımda modelden {thought, action, action_input} zorunlu JSON nesnesi
         üretilir (thought daima action'dan önce gelir; düşünce olmadan araç çağrılamaz).
      2. İki Aşamalı Karar Çıkarımı (Strict Decision Schema):
         Model 'final_decision' eylemini seçtiğinde, action_input eksik veya boş alan içeriyorsa
         (örn. Gemini veya küçük modellerin {} döndürmesi durumu), döngü kesilmez;
         decision_schema ile hedeflenmiş ikinci bir çıkarım çağrısı yapılarak zorunlu alanlar
         (threat_type, verdict, candidate_action vb.) eksiksiz temin edilir.
      3. Dürüst Hata ve Sınır Yönetimi (No Silent Fallback):
         Maksimum adım sınırına (max_steps) ulaşıldığında veya LLM bağlantı hatası oluştuğunda,
         kod yapay olarak 'NORMAL' veya 'APPROVED' uydurmaz. Açıkça 'ERROR' teşhis/hükmü,
         is_fallback=True ve fallback_type ('STEP_LIMIT', 'LLM_ERROR', 'MISSING_DECISION_FIELD')
         etiketleriyle döner.
      4. Araç Güvenliği ve Sağlamlık:
         - Parametre normalizasyonu (alias eşleme: örn. target -> ip).
         - Güvenlik sanitizasyonu (HTML/enjeksiyon ve uzunluk kırpma).
         - Mükerrer çağrı engelleme (aynı araç ve parametreler için önbellekten uyarı).
    """

    def __init__(
        self,
        agent_name: str,
        system_prompt: str,
        tools: Dict[str, AgentTool],
        base_url: str = OLLAMA_BASE_URL,
        model: str = OLLAMA_MODEL,
        max_steps: int = AGENT_MAX_STEPS,
        timeout: float = LLM_TIMEOUT,
        llm_provider: Optional[str] = None,
        decision_schema: Optional[dict] = None
    ):
        """
        AgentLoop başlatıcı.

        Argümanlar:
            agent_name: Ajan tanımlayıcısı (örn. 'ANALİST', 'MÜFETTİŞ').
            system_prompt: Ajanın sistem talimatı ve rol tanımı.
            tools: ReAct adımlarında kullanılabilecek AgentTool sözlüğü.
            base_url: Ollama API temel adresi.
            model: Ollama veya Gemini model adı.
            max_steps: Maksimum izin verilen ReAct muhakeme adımı.
            timeout: LLM API çağrıları için zaman aşımı süresi (saniye).
            llm_provider: 'ollama' veya 'gemini' (None ise config.LLM_PROVIDER kullanılır).
            decision_schema: 'final_decision' için zorunlu karar JSON şeması.
        """
        self.agent_name = agent_name
        self.system_prompt = system_prompt
        self.tools = tools
        self.base_url = base_url
        self.model = model
        self.max_steps = max_steps
        self.timeout = timeout
        self.supports_think_param = True
        self.llm_provider = (llm_provider or LLM_PROVIDER).lower()
        self.decision_schema = decision_schema

        if self.llm_provider == "gemini":
            self.gemini_client = GeminiClient(timeout=self.timeout)
        else:
            self.gemini_client = None

        # Build GBNF JSON Schema with 'thought' strictly ordered before 'action'
        self.react_schema = self._get_schema(force_final_decision=False)
        self.tool_catalog = self._build_tool_catalog()

    def _call_llm(self, messages: List[dict], schema: Optional[dict] = None) -> Optional[dict]:
        """Seçili LLM sağlayıcısına (Ollama veya Gemini) çağrı yapar."""
        if self.llm_provider == "gemini" and self.gemini_client:
            return self.gemini_client.call(messages, schema or self.react_schema)
        return self._call_ollama(messages, schema)

    def _build_tool_catalog(self) -> str:
        """
        Modelin hangi aracın ne işe yaradığını ve hangi parametreleri aldığını bilmesi için
        kısa bir araç kataloğu üretir (şema enum'u yalnızca isimleri verir).
        """
        lines = []
        for name, tool in self.tools.items():
            props = (tool.parameters or {}).get("properties", {}) or {}
            params = ", ".join(f"{p}: {spec.get('type', 'any')}" for p, spec in props.items())
            lines.append(f"- {name}({params}): {tool.description}")
        return "\n".join(lines)

    def _get_schema(self, force_final_decision: bool = False) -> dict:
        """
        Ollama GBNF kısıtı ve Gemini responseSchema için ReAct adım JSON şeması üretir.
        force_final_decision=True ise 'action' enum'ı yalnızca ['final_decision'] ile sınırlandırılır.
        """
        action_enum = ["final_decision"] if force_final_decision else (list(self.tools.keys()) + ["final_decision"])
        return {
            "type": "object",
            "properties": {
                "thought": {
                    "type": "string",
                    "maxLength": 280,
                    "description": "Kısa adım muhakemesi ve hipotez (en fazla 2 cümle)."
                },
                "action": {
                    "type": "string",
                    "enum": action_enum,
                    "description": "Çalıştırılacak araç adı veya 'final_decision'"
                },
                "action_input": {
                    "type": "object",
                    "description": "Seçilen aracın argümanları veya final_decision detay nesnesi"
                }
            },
            "required": ["thought", "action", "action_input"]
        }

    def _call_ollama(self, messages: List[dict], schema: Optional[dict] = None) -> Optional[dict]:
        url = f"{self.base_url}/api/chat"

        options = {
            "temperature": LLM_TEMPERATURE,
            "num_ctx": LLM_NUM_CTX,
            "num_predict": LLM_NUM_PREDICT,
            "num_thread": LLM_NUM_THREAD
        }

        payload: Dict[str, Any] = {
            "model": self.model,
            "messages": messages,
            "stream": False,
            "format": schema or self.react_schema,
            "keep_alive": LLM_KEEP_ALIVE,
            "options": options
        }

        # Handle thinking disabled if supported
        if not LLM_THINKING and self.supports_think_param:
            payload["think"] = False

        try:
            with httpx.Client(timeout=self.timeout) as client:
                resp = client.post(url, json=payload)
                if resp.status_code == 400 and "think" in payload and self.supports_think_param:
                    # Retry once without think param if Ollama version rejects it
                    self.supports_think_param = False
                    payload.pop("think", None)
                    resp = client.post(url, json=payload)

                if resp.status_code == 200:
                    data = resp.json()
                    content = data.get("message", {}).get("content", "").strip()
                    try:
                        return json.loads(content)
                    except json.JSONDecodeError:
                        logger.warning("[%s] Ollama çıktısı JSON olarak ayrıştırılamadı: %s", self.agent_name, content[:120])
                        return None
                else:
                    logger.warning("[%s] Ollama HTTP %d: %s", self.agent_name, resp.status_code, resp.text[:120])
                    return None
        except Exception as e:
            logger.warning("[%s] Ollama çağrı hatası: %s", self.agent_name, str(e))
            return None

    def _normalize_tool_args(self, action: str, args: dict) -> dict:
        normalized = dict(args)
        # Parameter aliases for robust tool execution
        if action == "check_allowlist":
            if "ip" in normalized and "target" not in normalized:
                normalized["target"] = normalized.pop("ip")
            elif "target_ip" in normalized and "target" not in normalized:
                normalized["target"] = normalized.pop("target_ip")
            elif "ip_address" in normalized and "target" not in normalized:
                normalized["target"] = normalized.pop("ip_address")
        elif action in ("inspect_ip_payloads", "query_ip_history", "check_beaconing", "check_data_volume", "check_lateral_movement"):
            if "target" in normalized and "ip" not in normalized:
                normalized["ip"] = normalized.pop("target")
            elif "target_ip" in normalized and "ip" not in normalized:
                normalized["ip"] = normalized.pop("target_ip")
            elif "ip_address" in normalized and "ip" not in normalized:
                normalized["ip"] = normalized.pop("ip_address")
        elif action == "check_service_latency":
            if "service" in normalized and "service_name" not in normalized:
                normalized["service_name"] = normalized.pop("service")
            elif "target" in normalized and "service_name" not in normalized:
                normalized["service_name"] = normalized.pop("target")
        return normalized

    def _sanitize_args(self, args: dict) -> dict:
        sanitized = {}
        for k, v in args.items():
            if isinstance(v, str):
                sanitized[k] = sanitize_text(v, max_length=120)
            elif isinstance(v, (int, float, bool)):
                sanitized[k] = v
            elif isinstance(v, list):
                sanitized[k] = [sanitize_text(i, max_length=60) if isinstance(i, str) else i for i in v[:10]]
            elif isinstance(v, dict):
                sanitized[k] = self._sanitize_args(v)
            else:
                sanitized[k] = v
        return sanitized

    def run(
        self,
        case_prompt: str,
        current_window: Optional[WindowStats] = None,
        memory_summary: str = "",
        extra_instructions: str = ""
    ) -> Tuple[dict, List[ReActStepRecord], List[ToolCallRecord]]:
        """
        ReAct muhakeme döngüsünü başlatır ve adım adım yürütür.

        Süreç:
          1. Her adımda modele bağlam, geçmiş gözlemler ve şema verilir.
          2. Model {thought, action, action_input} JSON nesnesi döner.
          3. Seçilen eylem bir araç ise:
             - Argümanlar normalleştirilir ve temizlenir.
             - Mükerrer çağrı kontrolü yapılır.
             - Araç çalıştırılır ve sonucu (observation) bir sonraki adım için mesaja eklenir.
          4. Seçilen eylem 'final_decision' ise:
             - Eğer karar alanları eksikse ve decision_schema tanımlıysa, zorunlu karar şemasıyla
               ikinci bir çıkarım çağrısı yapılarak alanlar temin edilir.
             - Nihai karar sözlüğü ile döngü başarıyla tamamlanır.
          5. Adım sınırına (max_steps) ulaşılır ve karar alınamazsa:
             - Karar şemasıyla son bir zorlama yapılır; yine alınamazsa açıkça ERROR döner.

        Dönüş:
            Tuple[dict, List[ReActStepRecord], List[ToolCallRecord]]:
              - final_decision_dict: Nihai teşhis/denetim kararı sözlüğü.
              - react_steps: Tüm ReAct adımlarının (düşünce, eylem, gözlem) kayıt listesi.
              - tool_calls: Çalıştırılan araç çağrılarının detay kayıtları.
        """
        react_steps: List[ReActStepRecord] = []
        tool_calls: List[ToolCallRecord] = []

        system_content = self.system_prompt
        if self.tool_catalog:
            system_content += f"\n\n[KULLANABİLECEĞİN ARAÇLAR]\n{self.tool_catalog}"
        if memory_summary:
            system_content += f"\n\n[SİSTEM HAFIZASI & ÖNCEKİ KARARLAR]\n{memory_summary}"
        if extra_instructions:
            system_content += f"\n\n[ÖZEL TALİMATLAR]\n{extra_instructions}"

        messages: List[dict] = [
            {"role": "system", "content": system_content},
            {"role": "user", "content": case_prompt}
        ]

        step_count = 0
        seen_tools: Dict[str, Any] = {}

        while step_count < self.max_steps:
            step_count += 1
            is_final_step = (step_count >= self.max_steps)
            remaining_steps = max(0, self.max_steps - step_count)

            if is_final_step:
                final_notice = (
                    f"\n\n[DİKKAT: Bu son adımdır ({step_count}/{self.max_steps}). "
                    f"Başka araç çağıramazsın. Eldeki delillerle ŞİMDİ 'action': 'final_decision' vermek zorundasın.]"
                )
                if messages and messages[-1]["role"] == "user":
                    messages[-1]["content"] += final_notice
                else:
                    messages.append({"role": "user", "content": final_notice.strip()})
                current_schema = self._get_schema(force_final_decision=True)
            else:
                current_schema = self._get_schema(force_final_decision=False)

            t_step_start = time.time()
            llm_response = self._call_llm(messages, schema=current_schema)
            step_duration_ms = round((time.time() - t_step_start) * 1000, 1)

            if not llm_response:
                # LLM timeout, quota error, or connection error: DO NOT create a fake NORMAL/APPROVED decision!
                fallback_reason = "LLM zaman aşımı, kota sınırı veya bağlantı hatası oluştu; güvenli gözlem moduna geçildi."
                system_state.log_thought(self.agent_name, f"⚠️ [LLM Hatası]: {fallback_reason}", level="WARN")
                fallback_decision = {
                    "action": "final_decision",
                    "threat_type": "ERROR",
                    "is_threat": False,
                    "candidate_action": "observe",
                    "proposal": "observe",
                    "verdict": "ERROR",
                    "approved_action": "observe",
                    "reason": fallback_reason,
                    "confidence": 0.0,
                    "is_fallback": True,
                    "fallback_type": "LLM_ERROR",
                    "error": fallback_reason
                }
                react_steps.append(ReActStepRecord(
                    step_number=step_count,
                    thought=fallback_reason,
                    action="final_decision",
                    action_input=fallback_decision,
                    observation=None,
                    duration_ms=step_duration_ms
                ))
                return fallback_decision, react_steps, tool_calls

            thought = llm_response.get("thought", "").strip()
            action = llm_response.get("action", "").strip()
            action_input = llm_response.get("action_input", {})
            if not isinstance(action_input, dict):
                action_input = {"raw_value": action_input}

            # Check if this is the final decision
            if action == "final_decision":
                # KATI ŞEMA ADIMI: Eğer decision_schema tanımlıysa ve action_input eksikse (veya model kararı thought'a gömmüşse)
                # LLM'den katı şema ile nihai karar alanlarını iste.
                if self.decision_schema:
                    required_keys = set(self.decision_schema.get("required", []))
                    has_required = bool(
                        required_keys
                        and isinstance(action_input, dict)
                        and required_keys.issubset(action_input.keys())
                        and all(action_input.get(k) not in (None, "") for k in required_keys if k not in ("target_ip", "target"))
                    )
                    if not has_required:
                        decision_prompt = (
                            f"Şu ana kadarki ReAct muhakemen:\n\"{thought}\"\n\n"
                            f"Eldeki telemetriyi ve bulguları değerlendirerek nihai karar nesnesini eksiksiz doldur."
                        )
                        decision_messages = list(messages) + [
                            {"role": "assistant", "content": json.dumps({"thought": thought, "action": "final_decision"}, ensure_ascii=False)},
                            {"role": "user", "content": decision_prompt}
                        ]
                        t_dec_start = time.time()
                        decision_resp = self._call_llm(decision_messages, schema=self.decision_schema)

                        if decision_resp and isinstance(decision_resp, dict):
                            if "reason" not in decision_resp or not decision_resp["reason"]:
                                decision_resp["reason"] = thought
                            action_input = decision_resp
                        else:
                            system_state.log_thought(
                                self.agent_name,
                                "⚠️ [Karar Şeması Hatası]: Model katı karar şemasını dolduramadı.",
                                level="WARN"
                            )
                            if not isinstance(action_input, dict) or not (action_input.get("threat_type") or action_input.get("verdict")):
                                action_input = {
                                    "threat_type": "ERROR",
                                    "is_threat": False,
                                    "candidate_action": "observe",
                                    "proposal": "observe",
                                    "verdict": "ERROR",
                                    "approved_action": "observe",
                                    "reason": thought or "Karar alanları eksik veya geçersiz.",
                                    "confidence": 0.0,
                                    "is_fallback": True,
                                    "fallback_type": "MISSING_DECISION_FIELD",
                                    "error": "Katı karar şeması doldurulamadı."
                                }

                react_steps.append(ReActStepRecord(
                    step_number=step_count,
                    thought=thought,
                    action="final_decision",
                    action_input=action_input,
                    observation="Nihai karar kaydedildi.",
                    duration_ms=step_duration_ms
                ))
                system_state.log_thought(
                    self.agent_name,
                    f"🎯 [Nihai Karar]: {thought}",
                    level="INFO"
                )
                return action_input, react_steps, tool_calls

            # Check if action is a registered tool
            if action in self.tools:
                tool = self.tools[action]
                normalized_input = self._normalize_tool_args(action, action_input)
                sanitized_input = self._sanitize_args(normalized_input)

                # Filter extraneous arguments not defined in tool's parameter schema
                if tool.parameters and "properties" in tool.parameters:
                    allowed_keys = set(tool.parameters["properties"].keys())
                    filtered_input = {k: v for k, v in sanitized_input.items() if k in allowed_keys}
                    exec_input = filtered_input if filtered_input or not sanitized_input else sanitized_input
                else:
                    exec_input = sanitized_input

                # Tool deduplication check
                cache_key = f"{action}:{json.dumps(exec_input, sort_keys=True)}"
                if cache_key in seen_tools:
                    prev_out = seen_tools[cache_key]
                    warning_output = {
                        "warning": "Bu sonucu zaten aldın. Lütfen farklı bir araç seçin veya eldeki delillerle 'final_decision' verin.",
                        "previous_result": prev_out
                    }
                    tool_record = ToolCallRecord(
                        tool_name=action,
                        arguments=exec_input,
                        output=warning_output,
                        duration_ms=0.0
                    )
                    system_state.log_thought(
                        self.agent_name,
                        f"⚠️ [Mükerrer Araç Engellendi]: {action}({exec_input}) daha önce çağrılmıştı, önbellekten uyarı döndürüldü.",
                        level="WARN"
                    )
                else:
                    t_tool_start = time.time()
                    try:
                        tool_record = tool.func(**exec_input)
                    except TypeError as te:
                        # Parameter mismatch: try calling with no args if tool accepts none, or format error
                        try:
                            tool_record = tool.func()
                        except Exception:
                            tool_record = ToolCallRecord(
                                tool_name=action,
                                arguments=exec_input,
                                output={"error": f"Parametre hatası: {str(te)}"},
                                duration_ms=round((time.time() - t_tool_start) * 1000, 1)
                            )
                    except Exception as e:
                        tool_record = ToolCallRecord(
                            tool_name=action,
                            arguments=exec_input,
                            output={"error": f"Araç çalıştırma hatası: {str(e)}"},
                            duration_ms=round((time.time() - t_tool_start) * 1000, 1)
                        )
                    seen_tools[cache_key] = tool_record.output

                tool_calls.append(tool_record)

                obs_summary = json.dumps(tool_record.output, ensure_ascii=False)
                # Keep observation concise for prompt context efficiency (<= 350 chars)
                if len(obs_summary) > 350:
                    obs_summary = obs_summary[:350] + "... [kısaltıldı]"

                react_steps.append(ReActStepRecord(
                    step_number=step_count,
                    thought=thought,
                    action=action,
                    action_input=exec_input,
                    observation=tool_record.output,
                    duration_ms=step_duration_ms
                ))

                system_state.log_thought(
                    self.agent_name,
                    f"🔧 [ReAct Adım {step_count}]: {thought} ➔ Araç: {action}({exec_input})",
                    level="INFO"
                )

                # Append assistant step and user observation to message history
                messages.append({
                    "role": "assistant",
                    "content": json.dumps({
                        "thought": thought,
                        "action": action,
                        "action_input": exec_input
                    }, ensure_ascii=False)
                })
                messages.append({
                    "role": "user",
                    "content": f"Gözlem ({action} çıktısı):\n{obs_summary}\n[Kalan adım hakkın: {remaining_steps}]. Elindeki delilleri değerlendir ve en uygun sonraki eylemi seç (başka bir araç veya 'final_decision')."
                })

            else:
                # Unknown action: guide the model back to valid tools
                avail_tools = list(self.tools.keys()) + ["final_decision"]
                err_msg = f"Geçersiz araç '{action}'. Kullanılabilir araçlar: {avail_tools}. Lütfen bu listeden bir araç veya 'final_decision' seçin."
                react_steps.append(ReActStepRecord(
                    step_number=step_count,
                    thought=thought,
                    action=action,
                    action_input=action_input,
                    observation=err_msg,
                    duration_ms=step_duration_ms
                ))

                messages.append({
                    "role": "assistant",
                    "content": json.dumps({
                        "thought": thought,
                        "action": action,
                        "action_input": action_input
                    }, ensure_ascii=False)
                })
                messages.append({
                    "role": "user",
                    "content": err_msg
                })

        # Step limit reached without final_decision: try to elicit decision via decision_schema, otherwise explicit ERROR fallback
        if self.decision_schema:
            limit_prompt = (
                f"Maksimum ReAct adım sınırına ({self.max_steps}) ulaşıldı. "
                f"Şimdiye kadar toplanan delillere dayanarak nihai karar nesnesini eksiksiz doldur."
            )
            dec_messages = list(messages) + [
                {"role": "user", "content": limit_prompt}
            ]
            final_resp = self._call_llm(dec_messages, schema=self.decision_schema)
            if final_resp and isinstance(final_resp, dict) and (final_resp.get("threat_type") or final_resp.get("verdict")):
                react_steps.append(ReActStepRecord(
                    step_number=step_count + 1,
                    thought="Adım sınırı sonrası zorunlu karar şeması dolduruldu.",
                    action="final_decision",
                    action_input=final_resp,
                    observation="Nihai karar kaydedildi.",
                    duration_ms=0.0
                ))
                return final_resp, react_steps, tool_calls

        limit_msg = f"Maksimum adım sınırına ({self.max_steps}) ulaşıldı ve geçerli bir nihai karar üretilemedi."
        system_state.log_thought(self.agent_name, f"⚠️ [Adım Sınırı]: {limit_msg}", level="WARN")
        fallback_decision = {
            "action": "final_decision",
            "threat_type": "ERROR",
            "is_threat": False,
            "candidate_action": "observe",
            "proposal": "observe",
            "verdict": "ERROR",
            "approved_action": "observe",
            "reason": limit_msg,
            "confidence": 0.0,
            "is_fallback": True,
            "fallback_type": "STEP_LIMIT",
            "error": limit_msg
        }
        react_steps.append(ReActStepRecord(
            step_number=step_count + 1,
            thought=limit_msg,
            action="final_decision",
            action_input=fallback_decision,
            observation=None,
            duration_ms=0.0
        ))
        return fallback_decision, react_steps, tool_calls


def llm_narrate(system_prompt: str, user_prompt: str, schema: dict, timeout: Optional[float] = None) -> Optional[dict]:
    """
    Tek adımlı, kısa zaman aşımlı LLM çağrısı (araç yok). Karar kod tarafından verilir;
    bu fonksiyon yalnızca gerekçe metni / LLM'in kendi görüşünü almak içindir.
    Hata, zaman aşımı veya geçersiz JSON durumunda None döner (sessiz 'NORMAL' kararı üretmez).
    """
    from agents.config import LLM_NARRATIVE_TIMEOUT
    url = f"{OLLAMA_BASE_URL}/api/chat"
    payload: Dict[str, Any] = {
        "model": OLLAMA_MODEL,
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ],
        "stream": False,
        "format": schema,
        "keep_alive": LLM_KEEP_ALIVE,
        "options": {"temperature": LLM_TEMPERATURE, "num_ctx": LLM_NUM_CTX,
                    "num_predict": min(LLM_NUM_PREDICT, 200), "num_thread": LLM_NUM_THREAD},
    }
    if not LLM_THINKING:
        payload["think"] = False
    try:
        with httpx.Client(timeout=timeout or LLM_NARRATIVE_TIMEOUT) as client:
            resp = client.post(url, json=payload)
            if resp.status_code == 400 and "think" in payload:
                payload.pop("think", None)
                resp = client.post(url, json=payload)
            if resp.status_code != 200:
                return None
            content = resp.json().get("message", {}).get("content", "").strip()
            return json.loads(content)
    except Exception as e:
        logger.warning("llm_narrate hatası: %s", str(e))
        return None
