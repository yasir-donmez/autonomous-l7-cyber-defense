from typing import List, Dict, Optional, Any
from pydantic import BaseModel, Field

class IPStats(BaseModel):
    ip: str
    req_count: int = 0
    auth_fail_count: int = 0
    unique_endpoints_count: int = 0
    error_count: int = 0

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

# --- Threat Hunter / Analyst Indictment Report (LLM 1) ---
class IndictmentReport(BaseModel):
    is_threat: bool = False
    threat_type: str = "NORMAL"  # NORMAL, DOS, DDOS, BRUTEFORCE, SCANNING, FLASH_CROWD
    confidence: float = 1.0
    target_ip: str = ""
    candidate_action: str = "observe"  # block_at_gateway, observe, rate_limit
    forensic_evidence: str = ""
    pre_tool_thought: str = ""   # ReAct Step 1: Hipotez & Neden Araç Çağrıldı?
    post_tool_thought: str = ""  # ReAct Step 2: Adli Sentez & Karar Gerekçesi
    thought_process: str = "Trafik normal ve güvenli görünüyor."
    tool_calls: List[ToolCallRecord] = Field(default_factory=list)

# Backward-compatibility alias for Diagnostician
DiagnosisReport = IndictmentReport

# --- Security Verifier / Critic Report (LLM 2) ---
class VerificationReport(BaseModel):
    verdict: str = "APPROVED"  # APPROVED, VETOED, DOWNGRADED
    approved_action: str = "observe"  # block_at_gateway, switch_to_backup, observe
    target: str = ""
    ttl_seconds: int = 30
    allowlist_passed: bool = True
    pre_tool_thought: str = ""   # ReAct Step 1: Denetim Hipotezi & Niyeti
    post_tool_thought: str = ""  # ReAct Step 2: Hüküm Muhakemesi & Karar
    verifier_thought: str = "Güvenlik incelemesi tamamlandı."
    service_impact: str = "Servisler sağlıklı"
    tool_calls: List[ToolCallRecord] = Field(default_factory=list)

class ActionProposal(BaseModel):
    action_type: str
    target: str
    ttl_seconds: int = 30
    reason: str = ""
    approved_by_guardrails: bool = False
    critic_verdict: str = "APPROVED"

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
