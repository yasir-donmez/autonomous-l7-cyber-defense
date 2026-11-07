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
    # raw_cv: ölçülemediyse None (eskiden sahte varsayılan 1.0 yazılıyordu).
    raw_cv: Optional[float] = None
    # Kayan pencere (agents/behavior.py) IP-başı kümülatif ölçümler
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

# --- Real Tool Call Trace Model ---
class ToolCallRecord(BaseModel):
    tool_name: str
    arguments: Dict[str, Any] = Field(default_factory=dict)
    output: Any = None
    duration_ms: float = 0.0

# --- Individual Step in JSON ReAct Loop ---
class ReActStepRecord(BaseModel):
    step_number: int
    thought: str = ""
    action: str = ""
    action_input: Dict[str, Any] = Field(default_factory=dict)
    observation: Any = None
    duration_ms: float = 0.0

# --- Threat Hunter / Analyst Indictment Report (LLM 1) ---
class IndictmentReport(BaseModel):
    """
    Tehdit Analisti (LLM 1) Suçlama Raporu.

    Alanlar:
      - is_threat: Trafik aktif bir saldırı veya tehdit mi?
      - threat_type: Teşhis edilen tehdit türü ('NORMAL', 'DOS', 'DDOS', 'BRUTEFORCE',
        'SCANNING', 'FLASH_CROWD', 'MALWARE', 'ERROR').
      - confidence: Modelin teşhisine olan güven skoru (0.0 - 1.0).
      - target_ip: Saldırgan IP adresi (tehdit yoksa boş string).
      - candidate_action: Önerilen güvenlik eylemi ('block_at_gateway', 'rate_limit', 'isolate', 'observe').
      - forensic_evidence: Bulunan somut adli delil özeti.
      - is_fallback: Karar deterministik kural motoru veya hata fallback'i ile mi üretildi?
      - fallback_type: Fallback türü ('HEURISTIC_FALLBACK', 'LLM_ERROR', 'STEP_LIMIT', 'MISSING_DECISION_FIELD').
      - error: Hata veya istisna açıklaması (varsa).
    """
    is_threat: bool = False
    threat_type: str = "NORMAL"  # NORMAL, DOS, DDOS, BRUTEFORCE, SCANNING, FLASH_CROWD, MALWARE, ERROR
    confidence: float = 1.0
    target_ip: str = ""
    candidate_action: str = "observe"  # block_at_gateway, observe, rate_limit, isolate
    forensic_evidence: str = ""
    pre_tool_thought: str = ""   # ReAct Step 1: Hipotez & Neden Araç Çağrıldı?
    post_tool_thought: str = ""  # ReAct Step 2: Adli Sentez & Karar Gerekçesi
    thought_process: str = "Trafik normal ve güvenli görünüyor."
    tool_calls: List[ToolCallRecord] = Field(default_factory=list)
    react_steps: List[ReActStepRecord] = Field(default_factory=list)
    revision_turn: int = 1
    # Deterministik kanıt motoru bulgusu bu suçlamayı doğruladı mı? (agents/behavior.py)
    evidence_confirmed: bool = False
    evidence_rule: str = ""
    llm_opinion: Dict[str, Any] = Field(default_factory=dict)
    is_fallback: bool = False
    fallback_type: str = ""  # HEURISTIC_FALLBACK, LLM_ERROR, STEP_LIMIT, MISSING_DECISION_FIELD
    error: str = ""

# Backward-compatibility alias for Diagnostician
DiagnosisReport = IndictmentReport

# --- Security Verifier / Critic Report (LLM 2) ---
class VerificationReport(BaseModel):
    """
    Güvenlik Müfettişi / Denetçi (LLM 2) Denetim Raporu.

    Alanlar:
      - verdict: Müfettiş denetim hükmü ('APPROVED', 'VETOED', 'DOWNGRADED', 'ERROR').
      - approved_action: Onaylanan eylem ('block_at_gateway', 'rate_limit', 'isolate', 'observe').
      - target: Hedef IP adresi.
      - ttl_seconds: Karantina süresi (saniye).
      - allowlist_passed: Korumalı altyapı güvenlik kontrolü başarılı mı?
      - is_red_line_rejection: Kritik altyapı kırmızı çizgi ihlali nedeniyle mi veto edildi?
      - is_fallback: Karar hata fallback'i ile mi üretildi?
      - fallback_type: Fallback türü ('ANALYST_ERROR', 'LLM_ERROR', 'STEP_LIMIT', 'MISSING_DECISION_FIELD').
      - error: Hata veya istisna açıklaması.
    """
    verdict: str = "APPROVED"  # APPROVED, VETOED, DOWNGRADED, ERROR
    approved_action: str = "observe"  # block_at_gateway, rate_limit, isolate, switch_to_backup, observe
    target: str = ""
    ttl_seconds: int = 30
    allowlist_passed: bool = True
    pre_tool_thought: str = ""   # ReAct Step 1: Denetim Hipotezi & Niyeti
    post_tool_thought: str = ""  # ReAct Step 2: Hüküm Muhakemesi & Karar
    verifier_thought: str = "Güvenlik incelemesi tamamlandı."
    service_impact: str = "Servisler sağlıklı"
    tool_calls: List[ToolCallRecord] = Field(default_factory=list)
    react_steps: List[ReActStepRecord] = Field(default_factory=list)
    veto_reason: str = ""
    is_red_line_rejection: bool = False
    red_line_reason: str = ""
    llm_opinion: Dict[str, Any] = Field(default_factory=dict)
    is_fallback: bool = False
    fallback_type: str = ""
    error: str = ""

class ActionProposal(BaseModel):
    """
    Uygulayıcıya (Executor) iletilecek eylem teklifi nesnesi.
    """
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

# --- Grouped Cycle Model for Structured Multi-Agent Flow ---
class AgentStepDetail(BaseModel):
    agent: str  # GÖZLEM, ANALİST (LLM 1), MÜFETTİŞ (LLM 2), UYGULAYICI
    status: str  # NORMAL, ALERT, WARN, SUCCESS
    duration_ms: float = 0.0
    summary: str
    thought: str = ""
    pre_tool_thought: str = ""   # ReAct Step 1: Hipotez / Denetim Niyeti
    post_tool_thought: str = ""  # ReAct Step 2: Sentez / Karar Hükmü
    tool_calls: List[ToolCallRecord] = Field(default_factory=list)
    react_steps: List[ReActStepRecord] = Field(default_factory=list)
    revision_turn: int = 1
    is_red_line_rejection: bool = False
    red_line_reason: str = ""
    details: Dict[str, Any] = Field(default_factory=dict)

class CycleRecord(BaseModel):
    cycle_id: int
    timestamp: float
    formatted_time: str
    total_duration_ms: float = 0.0
    threat_detected: bool = False
    threat_type: str = "NORMAL"
    observer_step: Optional[AgentStepDetail] = None
    diagnostician_step: Optional[AgentStepDetail] = None  # Analist (LLM 1)
    responder_step: Optional[AgentStepDetail] = None      # Müfettiş (LLM 2)
    executor_step: Optional[AgentStepDetail] = None       # Uygulayıcı
    revision_count: int = 0
    is_routine: bool = False
    red_line_triggered: bool = False
    red_line_reason: str = ""
    analyst_revisions: List[AgentStepDetail] = Field(default_factory=list)
    verifier_revisions: List[AgentStepDetail] = Field(default_factory=list)
