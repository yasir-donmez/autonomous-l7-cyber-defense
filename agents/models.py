from typing import List, Dict, Optional, Any
from pydantic import BaseModel, Field


class IPStats(BaseModel):
    ip: str
    req_count: int = 0
    auth_fail_count: int = 0
    unique_endpoints_count: int = 0
    error_count: int = 0
    total_bytes: int = 0
    avg_bytes: float = 0.0
    beaconing_score: float = 0.0
    is_periodic: bool = False
    raw_cv: Optional[float] = None
    win_req_count: int = 0
    win_401: int = 0
    win_404: int = 0
    win_unique_404_paths: int = 0
    win_unique_paths: int = 0
    win_peak_5s: int = 0
    win_avg_bytes: float = 0.0
    win_sens_hits: int = 0
    win_flow_cv: Optional[float] = None
    win_flow_n: int = 0
    win_all_req_cv: Optional[float] = None


class WindowStats(BaseModel):
    timestamp: float
    window_start: str
    window_duration_seconds: int
    total_requests: int = 0
    req_per_sec: float = 0.0
    unique_ips: int = 0
    max_req_per_ip: int = 0
    error_rate: float = 0.0
    auth_fail_rate: float = 0.0
    unique_endpoints: int = 0
    avg_payload_size: float = 0.0
    top_ips: List[IPStats] = Field(default_factory=list)
    endpoints: Dict[str, int] = Field(default_factory=dict)


# --- CyberHybridNet Teşhis Raporu ---
class IndictmentReport(BaseModel):
    """
    CyberHybridNet Derin Öğrenme Teşhis Raporu.
    """
    is_threat: bool = False
    threat_type: str = "NORMAL"  # NORMAL, DOS, BRUTEFORCE, SCANNING, FLASH_CROWD, MALWARE, ERROR
    confidence: float = 1.0
    target_ip: str = ""
    candidate_action: str = "observe"  # block_at_gateway, observe, rate_limit, isolate
    forensic_evidence: str = ""
    thought_process: str = "Trafik normal ve güvenli görünüyor."
    class_probabilities: Dict[str, float] = Field(default_factory=dict)
    attention_weights: List[float] = Field(default_factory=list)
    attention_peak_step: int = 1
    key_features: Dict[str, Any] = Field(default_factory=dict)
    inference_latency_ms: float = 0.0
    is_fallback: bool = False
    fallback_type: str = ""
    error: str = ""


# Geriye dönük takma ad
DiagnosisReport = IndictmentReport


# --- Güvenlik Denetçisi / Guardrail Raporu ---
class VerificationReport(BaseModel):
    """
    Güvenlik Denetçisi (Guardrail & Güven Kapısı) Denetim Raporu.
    """
    verdict: str = "APPROVED"  # APPROVED, VETOED, DOWNGRADED, ERROR
    approved_action: str = "observe"  # block_at_gateway, rate_limit, isolate, observe
    target: str = ""
    ttl_seconds: int = 30
    allowlist_passed: bool = True
    verifier_thought: str = "Güvenlik incelemesi tamamlandı."
    service_impact: str = "Servisler sağlıklı"
    guardrail_checks: Dict[str, Any] = Field(default_factory=dict)
    veto_reason: str = ""
    is_red_line_rejection: bool = False
    red_line_reason: str = ""
    is_fallback: bool = False
    fallback_type: str = ""
    error: str = ""


class ActionProposal(BaseModel):
    """Uygulayıcıya (Executor) iletilecek eylem teklifi nesnesi."""
    action_type: str  # block_at_gateway, rate_limit, isolate, release, restart_service, switch_to_backup, switch_back, observe
    target: str
    ttl_seconds: int = 30
    reason: str = ""
    approved_by_guardrails: bool = False
    critic_verdict: str = "APPROVED"  # APPROVED, VETOED, ERROR


class EventRecord(BaseModel):
    event_id: str
    timestamp: float
    threat_type: str
    target: str
    action_taken: str
    status: str
    ttl_remaining: int = 0
    reasoning: str = ""
    details: Dict[str, Any] = Field(default_factory=dict)


class ScratchpadEntry(BaseModel):
    timestamp: float
    agent: str
    message: str
    level: str = "INFO"


# --- Yapılandırılmış Ajan Adım Detayı ---
class AgentStepDetail(BaseModel):
    agent: str  # GÖZLEM, DL ANALİST, GÜVENLİK DENETÇİSİ, UYGULAYICI
    status: str  # NORMAL, ALERT, WARN, SUCCESS
    duration_ms: float = 0.0
    summary: str = ""
    thought: str = ""
    is_red_line_rejection: bool = False
    red_line_reason: str = ""
    details: Dict[str, Any] = Field(default_factory=dict)


# --- 3 Saniyelik Canlı Telemetri ve Savunma Döngüsü Kaydı ---
class CycleRecord(BaseModel):
    cycle_id: int
    timestamp: float
    formatted_time: str
    total_duration_ms: float = 0.0
    threat_detected: bool = False
    threat_type: str = "NORMAL"
    target_ip: str = ""
    candidate_action: str = "observe"
    class_probabilities: Dict[str, float] = Field(default_factory=dict)
    attention_weights: List[float] = Field(default_factory=list)
    attention_peak_step: int = 1
    key_features: Dict[str, Any] = Field(default_factory=dict)
    inference_latency_ms: float = 0.0
    guardrail_checks: Dict[str, Any] = Field(default_factory=dict)
    observer_step: Optional[AgentStepDetail] = None
    diagnostician_step: Optional[AgentStepDetail] = None
    responder_step: Optional[AgentStepDetail] = None
    executor_step: Optional[AgentStepDetail] = None
    red_line_triggered: bool = False
    red_line_reason: str = ""
