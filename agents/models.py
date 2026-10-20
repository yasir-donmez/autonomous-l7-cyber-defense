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

class DiagnosisReport(BaseModel):
    is_threat: bool = False
    threat_type: str = "NORMAL"  # NORMAL, DOS, DDOS, BRUTEFORCE, SCANNING, FLASH_CROWD
    confidence: float = 1.0
    attacker_ips: List[str] = Field(default_factory=list)
    is_flash_crowd: bool = False
    thought_process: str = "Trafik normal ve güvenli görünüyor."
    reasoning_tr: str = "Trafik normal ve güvenli görünüyor."
    recommended_action: str = "observe"

class ActionProposal(BaseModel):
    action_type: str
    target: str
    ttl_seconds: int = 30
    reason: str = ""
    approved_by_guardrails: bool = False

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
    agent: str  # GÖZLEM, TEŞHİS, MÜDAHALE, UYGULAYICI
    status: str  # NORMAL, ALERT, WARN, SUCCESS
    duration_ms: float = 0.0
    summary: str
    thought: str = ""
    details: Dict[str, Any] = Field(default_factory=dict)

class CycleRecord(BaseModel):
    cycle_id: int
    timestamp: float
    formatted_time: str
    total_duration_ms: float = 0.0
    threat_detected: bool = False
    threat_type: str = "NORMAL"
    observer_step: Optional[AgentStepDetail] = None
    diagnostician_step: Optional[AgentStepDetail] = None
    responder_step: Optional[AgentStepDetail] = None
    executor_step: Optional[AgentStepDetail] = None
