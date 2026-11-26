import time
import logging
from typing import List, Dict, Optional

from agents.config import ALLOWLIST, SENSITIVE_ENDPOINTS, SEQUENCE_WINDOW_SECONDS
from agents.models import WindowStats, EventRecord, ScratchpadEntry, CycleRecord

logger = logging.getLogger("system_state")


class SystemState:
    def __init__(self):
        self.window_history: List[WindowStats] = []
        self.scratchpad: List[ScratchpadEntry] = []
        self.events: Dict[str, EventRecord] = {}
        self.active_quarantines: Dict[str, float] = {}
        self.active_rate_limits: Dict[str, float] = {}

        self.service_health: Dict[str, bool] = {
            "gateway": True,
            "auth-service": True,
            "order-service": True,
            "payment-service": True,
        }

        self.raw_requests_buffer: List[dict] = []
        self.cycles: List[CycleRecord] = []
        self.cycle_counter: int = 1

        self.baseline_payload_bytes: float = 1500.0
        self.clean_payload_samples: List[float] = []
        self.baseline_rps_samples: List[float] = []
        self.baseline_rps: Optional[float] = None
        self.is_alarm_active: bool = False

        self.decision_history: List[dict] = []
        self.red_line_rejections: List[dict] = []
        self.is_agent_busy: bool = False
        self.last_decision_timestamp: float = time.time()
        self.behavior: dict = {}

    def reset_for_test(self) -> None:
        """Her test koşusu öncesi tam sıfırlama."""
        self.window_history.clear()
        self.raw_requests_buffer.clear()
        self.active_quarantines.clear()
        self.active_rate_limits.clear()
        self.events.clear()
        self.decision_history.clear()
        self.red_line_rejections.clear()
        self.clean_payload_samples.clear()
        self.baseline_payload_bytes = 1500.0
        self.baseline_rps_samples.clear()
        self.baseline_rps = None
        self.is_alarm_active = False
        self.behavior = {}

    reset = reset_for_test

    def add_window(self, stats: WindowStats) -> None:
        self.window_history.append(stats)
        if len(self.window_history) > 100:
            self.window_history.pop(0)

        # Baseline Poisoning Koruması: alarm aktifken taban çizgisi güncellenmez
        if not self.is_alarm_active and stats.total_requests > 0:
            clean_bytes = 0
            clean_count = 0
            for ip_stat in stats.top_ips:
                if ip_stat.ip not in self.active_quarantines and ip_stat.error_count == 0:
                    clean_bytes += getattr(ip_stat, "total_bytes", 0)
                    clean_count += ip_stat.req_count
            if clean_count > 0:
                avg_sample = clean_bytes / clean_count
                self.clean_payload_samples.append(avg_sample)
                if len(self.clean_payload_samples) > 50:
                    self.clean_payload_samples.pop(0)
                self.baseline_payload_bytes = sum(self.clean_payload_samples) / len(self.clean_payload_samples)

            self.baseline_rps_samples.append(stats.req_per_sec)
            if len(self.baseline_rps_samples) > 60:
                self.baseline_rps_samples.pop(0)
            if len(self.baseline_rps_samples) >= 5:
                self.baseline_rps = round(sum(self.baseline_rps_samples) / len(self.baseline_rps_samples), 1)

    def add_decision(self, decision: dict) -> None:
        self.decision_history.append(decision)
        if len(self.decision_history) > 20:
            self.decision_history.pop(0)
        self.last_decision_timestamp = time.time()

    def add_red_line_rejection(self, target: str, action: str, reason: str) -> None:
        record = {
            "timestamp": time.time(),
            "target": target,
            "action": action,
            "reason": reason,
        }
        self.red_line_rejections.append(record)
        if len(self.red_line_rejections) > 50:
            self.red_line_rejections.pop(0)
        self.log_thought("GUARDRAIL", f"KIRMIZI ÇİZGİ REDDİ: {action} ({target}) reddedildi! Neden: {reason}", level="ALERT")

    def get_traffic_summary(self, since_timestamp: Optional[float] = None) -> dict:
        """Son 24 saniyelik (8 x 3s) pencerelerin kompakt özetini üretir."""
        now = time.time()
        start_time = since_timestamp or (now - SEQUENCE_WINDOW_SECONDS)

        windows = [w for w in self.window_history if w.timestamp >= start_time]
        if not windows:
            windows = self.window_history[-3:] if self.window_history else []

        if not windows:
            return {
                "window_count": 0,
                "total_requests": 0,
                "avg_rps": 0.0,
                "peak_rps": 0.0,
                "avg_error_rate": 0.0,
                "avg_auth_fail_rate": 0.0,
                "unique_ips_count": 0,
                "top_ips": [],
                "top_endpoints": {},
                "summary_text": "Trafik verisi henüz mevcut değil.",
            }

        total_reqs = sum(w.total_requests for w in windows)
        total_duration = sum(w.window_duration_seconds for w in windows) or 1
        avg_rps = round(total_reqs / total_duration, 1)
        peak_rps = round(max((w.req_per_sec for w in windows), default=0.0), 1)
        avg_err = round(sum(w.error_rate for w in windows) / len(windows), 2)
        avg_auth = round(sum(w.auth_fail_rate for w in windows) / len(windows), 2)

        ip_aggregates: Dict[str, dict] = {}
        endpoint_aggregates: Dict[str, int] = {}

        for w in windows:
            for ip_stat in w.top_ips:
                if ip_stat.ip not in ip_aggregates:
                    ip_aggregates[ip_stat.ip] = {
                        "ip": ip_stat.ip,
                        "req_count": 0,
                        "auth_fail_count": 0,
                        "error_count": 0,
                        "total_bytes": 0,
                        "unique_endpoints": 0,
                        "beaconing_score": 0.0,
                        "is_periodic": False,
                        "raw_cv": getattr(ip_stat, "raw_cv", None),
                    }
                agg = ip_aggregates[ip_stat.ip]
                agg["req_count"] += ip_stat.req_count
                agg["auth_fail_count"] += ip_stat.auth_fail_count
                agg["error_count"] += ip_stat.error_count
                agg["total_bytes"] += getattr(ip_stat, "total_bytes", 0)

                cvs = [v for v in (agg.get("raw_cv"), getattr(ip_stat, "raw_cv", None)) if v is not None]
                agg["raw_cv"] = min(cvs) if cvs else None

                for k in (
                    "win_req_count", "win_401", "win_404", "win_unique_404_paths",
                    "win_unique_paths", "win_peak_5s", "win_avg_bytes",
                    "win_sens_hits", "win_flow_cv", "win_flow_n",
                ):
                    agg[k] = getattr(ip_stat, k, None)

                agg["unique_endpoints"] = max(agg["unique_endpoints"], getattr(ip_stat, "unique_endpoints_count", 0))
                if getattr(ip_stat, "is_periodic", False):
                    agg["is_periodic"] = True
                    agg["beaconing_score"] = max(agg["beaconing_score"], getattr(ip_stat, "beaconing_score", 0.0))

            for ep, count in w.endpoints.items():
                endpoint_aggregates[ep] = endpoint_aggregates.get(ep, 0) + count

        sorted_top_ips = sorted(
            ip_aggregates.values(),
            key=lambda x: (x.get("win_req_count") or 0, x["req_count"]),
            reverse=True,
        )[:10]
        for item in sorted_top_ips:
            cnt = item["req_count"]
            item["share_pct"] = round((cnt / total_reqs) * 100, 1) if total_reqs > 0 else 0.0
            item["avg_bytes"] = round(item["total_bytes"] / cnt, 1) if cnt > 0 else 0.0

        sorted_top_eps = dict(sorted(endpoint_aggregates.items(), key=lambda x: x[1], reverse=True)[:5])

        exfil_thresh = max(self.baseline_payload_bytes * 5.0, 20000.0)
        has_sensitive_traffic = any(endpoint_aggregates.get(sep, 0) > 0 for sep in SENSITIVE_ENDPOINTS)

        beaconing_ips = [item["ip"] for item in sorted_top_ips if item["is_periodic"] and item["ip"] not in ALLOWLIST]
        exfiltration_ips = [
            item["ip"] for item in sorted_top_ips
            if item["ip"] not in ALLOWLIST and (
                item.get("avg_bytes", 0) >= exfil_thresh
                or (has_sensitive_traffic and item.get("avg_bytes", 0) >= 8000.0)
            )
        ]

        notes = []
        if beaconing_ips:
            notes.append(f"Periyodik C2 İpucu: {', '.join(beaconing_ips)}")
        if exfiltration_ips:
            notes.append(f"Yüksek Hacimli Veri Çekimi: {', '.join(exfiltration_ips)}")
        note_str = (" | " + "; ".join(notes)) if notes else ""

        summary_text = (
            f"Son {len(windows)} pencerede ({total_duration}s) toplam {total_reqs} istek. "
            f"Ortalama RPS: {avg_rps}, Zirve RPS: {peak_rps}. "
            f"Hata Oranı: %{int(avg_err * 100)}, Yetki Hatası: %{int(avg_auth * 100)}. "
            f"Tekil IP: {len(ip_aggregates)}.{note_str}"
        )

        return {
            "window_count": len(windows),
            "total_duration_seconds": total_duration,
            "total_requests": total_reqs,
            "avg_rps": avg_rps,
            "peak_rps": peak_rps,
            "avg_error_rate": avg_err,
            "avg_auth_fail_rate": avg_auth,
            "unique_ips_count": len(ip_aggregates),
            "top_ips": sorted_top_ips,
            "top_endpoints": sorted_top_eps,
            "beaconing_ips": beaconing_ips,
            "exfiltration_ips": exfiltration_ips,
            "service_health": dict(self.service_health),
            "summary_text": summary_text,
        }

    def add_raw_requests(self, entries: List[dict]) -> None:
        self.raw_requests_buffer.extend(entries)
        if len(self.raw_requests_buffer) > 1000:
            self.raw_requests_buffer = self.raw_requests_buffer[-1000:]

    def log_thought(self, agent: str, message: str, level: str = "INFO") -> None:
        entry = ScratchpadEntry(
            timestamp=time.time(),
            agent=agent,
            message=message,
            level=level,
        )
        self.scratchpad.append(entry)
        if len(self.scratchpad) > 100:
            self.scratchpad.pop(0)
        log_msg = f"[{entry.agent}] [{entry.level}] {entry.message}"
        if entry.level == "ALERT":
            logger.error(log_msg)
        elif entry.level == "WARN":
            logger.warning(log_msg)
        else:
            logger.info(log_msg)

    def add_cycle(self, cycle: CycleRecord) -> None:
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
            reasoning=reason,
        )
        self.events[evt_id] = new_event
        return new_event

    def add_quarantine(self, target: str, ttl_seconds: int) -> None:
        self.active_quarantines[target] = time.time() + ttl_seconds

    def check_expired_quarantines(self) -> List[str]:
        now = time.time()
        expired = []
        for target, expires_at in list(self.active_quarantines.items()):
            if now >= expires_at:
                expired.append(target)
                del self.active_quarantines[target]
        return expired

    def add_rate_limit(self, target: str, ttl_seconds: int) -> None:
        self.active_rate_limits[target] = time.time() + ttl_seconds

    def check_expired_rate_limits(self) -> List[str]:
        now = time.time()
        expired = []
        for target, expires_at in list(self.active_rate_limits.items()):
            if now >= expires_at:
                expired.append(target)
                del self.active_rate_limits[target]
        return expired

    def get_recent_windows(self, n: int = 5) -> List[WindowStats]:
        return self.window_history[-n:]


system_state = SystemState()
