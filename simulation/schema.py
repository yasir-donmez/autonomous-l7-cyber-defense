"""
simulation/schema.py
~~~~~~~~~~~~~~~~~~~~
Senaryo YAML Şeması ve Pydantic Doğrulama Modelleri:
  - doc/TRAFIK_VE_SALDIRI_KURGUSU.md belgesine tam uyumlu L7 senaryo yapılandırması.
  - Hatalı veya eksik alanlarda net Türkçe doğrulama mesajları üretir.
"""
from typing import List, Dict, Any, Optional
from pydantic import BaseModel, Field, field_validator, model_validator


VALID_CATEGORIES = {
    "NORMAL",
    "FLASH_CROWD",
    "L7_DOS",
    "BRUTE_FORCE",
    "WEB_SCAN",
    "C2_EXFIL",
}

VALID_DRIVER_TYPES = {
    "python_custom",
    "k6",
    "ffuf",
    "hydra",
    "slowhttptest",
    "sqlmap",
    "normal_persona",
}

VALID_IP_MODES = {
    "single",
    "distributed",
    "round_robin",
    "random",
}


class TargetConfig(BaseModel):
    """Hedef uç nokta ve HTTP istek özellikleri."""
    endpoint: str = Field(..., description="Hedef mikroservis uç noktası (örn. /orders veya /auth/login)")
    method: str = Field(default="GET", description="HTTP metodu (GET, POST, PUT, DELETE)")
    headers: Dict[str, str] = Field(default_factory=dict, description="İstek başlıkları (örn. X-Forwarded-For, User-Agent)")
    params: Dict[str, Any] = Field(default_factory=dict, description="URL sorgu parametreleri")
    body: Optional[Any] = Field(default=None, description="POST/PUT istek gövdesi (JSON veya form-data)")

    @field_validator("method")
    @classmethod
    def validate_method(cls, v: str) -> str:
        v_upper = v.upper().strip()
        if v_upper not in {"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"}:
            raise ValueError(f"Geçersiz HTTP metodu: '{v}'. İzin verilenler: GET, POST, PUT, DELETE, PATCH")
        return v_upper

    @field_validator("endpoint")
    @classmethod
    def validate_endpoint(cls, v: str) -> str:
        if not v.startswith("/"):
            raise ValueError(f"Endpoint mutlaka '/' ile başlamalıdır. Girilen: '{v}'")
        return v


class DriverConfig(BaseModel):
    """Saldırı veya trafik çalıştırıcı motorunun ayarları."""
    type: str = Field(..., description="Sürücü türü (python_custom, k6, ffuf, hydra, slowhttptest, sqlmap, normal_persona)")
    variant: Optional[str] = Field(default=None, description="Yapılandırılmış saldırı/trafik alt varyantı (örn. http_flood, password_spray, c2_exfil)")
    rps: Optional[float] = Field(default=None, description="Saniyedeki hedef istek hızı (req/s)")
    concurrency: int = Field(default=1, ge=1, description="Eşzamanlı iş parçacığı veya sanal kullanıcı sayısı")
    tool_args: Dict[str, Any] = Field(default_factory=dict, description="Sürücü veya araca özel argümanlar")
    custom_script: Optional[str] = Field(default=None, description="Özel python/k6 betik dosyası adı")

    @field_validator("type")
    @classmethod
    def validate_type(cls, v: str) -> str:
        v_clean = v.lower().strip()
        if v_clean not in VALID_DRIVER_TYPES:
            raise ValueError(f"Geçersiz sürücü türü: '{v}'. Desteklenen sürücüler: {', '.join(sorted(VALID_DRIVER_TYPES))}")
        return v_clean


class ClientConfig(BaseModel):
    """İstemci IP havuzu ve ağ zamanlama özellikleri."""
    ip_pool: List[str] = Field(default_factory=list, description="Kullanılacak kaynak IP adresleri havuzu")
    ip_mode: str = Field(default="single", description="IP seçim modu (single, distributed, round_robin, random)")
    jitter_min_sec: float = Field(default=0.0, ge=0.0, description="İstekler arası minimum rastgele gecikme (saniye)")
    jitter_max_sec: float = Field(default=0.0, ge=0.0, description="İstekler arası maksimum rastgele gecikme (saniye)")

    @field_validator("ip_mode")
    @classmethod
    def validate_ip_mode(cls, v: str) -> str:
        v_clean = v.lower().strip()
        if v_clean not in VALID_IP_MODES:
            raise ValueError(f"Geçersiz IP modu: '{v}'. İzin verilenler: {', '.join(sorted(VALID_IP_MODES))}")
        return v_clean

    @model_validator(mode="after")
    def validate_jitter(self):
        if self.jitter_max_sec < self.jitter_min_sec:
            raise ValueError(f"jitter_max_sec ({self.jitter_max_sec}) jitter_min_sec ({self.jitter_min_sec}) değerinden küçük olamaz.")
        return self


class ScenarioConfig(BaseModel):
    """
    Kök Senaryo Yapılandırma Şeması.
    Tek bir YAML dosyasından okunur ve tüm parametrelerin tutarlılığını garanti eder.
    """
    name: str = Field(..., description="Senaryonun benzersiz kimliği (örn. dos_http_flood_single)")
    description: str = Field(default="", description="Senaryonun kısa Türkçe açıklaması")
    category: str = Field(..., description="Tehdit veya trafik sınıfı (NORMAL, FLASH_CROWD, L7_DOS, BRUTE_FORCE, WEB_SCAN, C2_EXFIL)")
    duration_seconds: int = Field(default=24, ge=3, description="Senaryonun çalışma süresi (en az 3 saniye)")
    seed: int = Field(default=42, description="Tekrarlanabilirlik tohumu")
    target: TargetConfig
    driver: DriverConfig
    client: ClientConfig = Field(default_factory=ClientConfig)
    metadata: Dict[str, Any] = Field(default_factory=dict, description="Ek açıklayıcı bilgiler, MITRE eşlemesi, araç sürümü")

    @field_validator("category")
    @classmethod
    def validate_category(cls, v: str) -> str:
        v_upper = v.upper().strip()
        if v_upper not in VALID_CATEGORIES:
            raise ValueError(f"Geçersiz senaryo kategorisi: '{v}'. İzin verilenler: {', '.join(sorted(VALID_CATEGORIES))}")
        return v_upper
