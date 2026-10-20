import time
from datetime import datetime
from typing import List, Dict, Optional
from agents.models import WindowStats, EventRecord, ScratchpadEntry, CycleRecord

class SystemState:
    def __init__(self):
        # Window history (last 60 windows for charts)
        self.window_history: List[WindowStats] = []
        
        # Scratchpad logs for the dashboard thought-stream (last 100 entries)
        self.scratchpad: List[ScratchpadEntry] = []
        
        # Active Events (event_id -> EventRecord)
        self.events: Dict[str, EventRecord] = {}
        
        # Active Quarantines: target (IP) -> expiration_timestamp
        self.active_quarantines: Dict[str, float] = {}

        # Node / Service Health Status
        self.service_health: Dict[str, bool] = {
            "gateway": True,
            "auth-service": True,
            "order-service": True,
            "payment-service": True,
            "payment-backup": True
        }

        # Backup redirection state
        self.payment_backup_active: bool = False

        # Raw requests buffer for forensic tools (last 1000 requests)
        self.raw_requests_buffer: List[dict] = []

        # Grouped Multi-Agent Cycles (last 30 cycles)
        self.cycles: List[CycleRecord] = []
        self.cycle_counter: int = 1

    def add_window(self, stats: WindowStats):
        self.window_history.append(stats)
        if len(self.window_history) > 60:
            self.window_history.pop(0)

    def add_raw_requests(self, entries: List[dict]):
        self.raw_requests_buffer.extend(entries)
        if len(self.raw_requests_buffer) > 1000:
            self.raw_requests_buffer = self.raw_requests_buffer[-1000:]

    def log_thought(self, agent: str, message: str, level: str = "INFO"):
        entry = ScratchpadEntry(
            timestamp=time.time(),
            agent=agent,
            message=message,
            level=level
        )
        self.scratchpad.append(entry)
        if len(self.scratchpad) > 100:
            self.scratchpad.pop(0)
        print(f"[{entry.agent}] [{entry.level}] {entry.message}")

    def add_cycle(self, cycle: CycleRecord):
        self.cycles.append(cycle)
        if len(self.cycles) > 30:
            self.cycles.pop(0)

    def get_or_create_event(self, threat_type: str, target: str, reason: str) -> EventRecord:
        for evt in self.events.values():
            if evt.target == target and evt.status in ["OPEN", "MITIGATED"]:
                evt.reasoning = reason
                evt.timestamp = time.time()
                return evt

        evt_id = f"evt-{int(time.time()*1000)}"
        new_event = EventRecord(
            event_id=evt_id,
            timestamp=time.time(),
            threat_type=threat_type,
            target=target,
            action_taken="pending",
            status="OPEN",
            ttl_remaining=0,
            reasoning=reason
        )
        self.events[evt_id] = new_event
        return new_event

    def add_quarantine(self, target: str, ttl_seconds: int):
        self.active_quarantines[target] = time.time() + ttl_seconds

    def check_expired_quarantines(self) -> List[str]:
        now = time.time()
        expired = []
        for target, expires_at in list(self.active_quarantines.items()):
            if now >= expires_at:
                expired.append(target)
                del self.active_quarantines[target]
        return expired

    def get_recent_windows(self, n: int = 5) -> List[WindowStats]:
        return self.window_history[-n:]

# Global shared instance
system_state = SystemState()
