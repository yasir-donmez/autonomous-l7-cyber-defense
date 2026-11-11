import time
import logging
from typing import List, Dict
from agents.config import ALLOWLIST, SENSITIVE_ENDPOINTS
from agents.models import WindowStats, EventRecord, ScratchpadEntry, CycleRecord

logger = logging.getLogger("system_state")

class SystemState:
    def __init__(self):
        # Window history (ring buffer, last 100 windows for charts and summaries)
        self.window_history: List[WindowStats] = []

        # Scratchpad logs for the dashboard thought-stream (last 100 entries)
        self.scratchpad: List[ScratchpadEntry] = []

        # Active Events (event_id -> EventRecord)
        self.events: Dict[str, EventRecord] = {}

        # Active Quarantines: target (IP) -> expiration_timestamp
        self.active_quarantines: Dict[str, float] = {}

        # Active Rate Limits: target (IP) -> expiration_timestamp
        self.active_rate_limits: Dict[str, float] = {}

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

        # Dynamic Payload Baseline (with baseline poisoning protection)
        self.baseline_payload_bytes: float = 1500.0  # initial baseline
        self.clean_payload_samples: List[float] = []
        self.baseline_rps_samples: List[float] = []
        self.baseline_rps: Optional[float] = None
        self.is_alarm_active: bool = False

        # Memory & Audit Tracking
        self.decision_history: List[dict] = []  # last 10 decisions
        self.red_line_rejections: List[dict] = []  # audit trail of red line rejections
        self.is_agent_busy: bool = False
        self.last_decision_timestamp: float = time.time()

        # Davranış kanıt motorunun son çıktısı (agents/behavior.py; observer her adımda günceller)
        self.behavior: dict = {}

    def reset_for_test(self):
        """Her test koşusu öncesi tam sıfırlama (pencere, tamponlar, hafıza, olaylar, engel durumu)."""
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

    def add_window(self, stats: WindowStats):
        self.window_history.append(stats)
        if len(self.window_history) > 100:
            self.window_history.pop(0)

        # Baseline Poisoning Koruması:
        # Sistem alarm/saldırı altındayken taban çizgisi güncellenmez.
        # Yalnızca karantinada olmayan ve hatasız meşru istemcilerden örnek toplanır.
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

            # Canlı hareketli ortalama ile baseline RPS takibi (son 60 pencere = ~3 dakika)
            self.baseline_rps_samples.append(stats.req_per_sec)
            if len(self.baseline_rps_samples) > 60:
                self.baseline_rps_samples.pop(0)
            if len(self.baseline_rps_samples) >= 5:
                self.baseline_rps = round(sum(self.baseline_rps_samples) / len(self.baseline_rps_samples), 1)

    def add_decision(self, decision: dict):
        self.decision_history.append(decision)
        if len(self.decision_history) > 10:
            self.decision_history.pop(0)
        self.last_decision_timestamp = time.time()

    def add_red_line_rejection(self, target: str, action: str, reason: str):
        record = {
            "timestamp": time.time(),
            "target": target,
            "action": action,
            "reason": reason
        }
        self.red_line_rejections.append(record)
        if len(self.red_line_rejections) > 50:
            self.red_line_rejections.pop(0)
        self.log_thought("GUARDRAIL", f"KIRMIZI ÇİZGİ REDDİ: {action} ({target}) reddedildi! Neden: {reason}", level="ALERT")

    def get_traffic_summary(self, since_timestamp: float = None) -> dict:
        """
        'Son karardan bu yana' veya son X saniyedeki pencerelerin toplu özetini üretir.
        Ham pencereler yerine ajana kompakt, yüksek sinyalli özet sunar.
        """
        now = time.time()
        start_time = since_timestamp or (now - 30.0)

        # Filter windows in range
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
                "summary_text": "Trafik verisi henüz mevcut değil."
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
                        "raw_cv": getattr(ip_stat, "raw_cv", None)
                    }
                ip_aggregates[ip_stat.ip]["req_count"] += ip_stat.req_count
                ip_aggregates[ip_stat.ip]["auth_fail_count"] += ip_stat.auth_fail_count
                ip_aggregates[ip_stat.ip]["error_count"] += ip_stat.error_count
                ip_aggregates[ip_stat.ip]["total_bytes"] += getattr(ip_stat, "total_bytes", 0)
                # raw_cv ölçülemediyse None kalır (sahte 1.0 yazılmaz); ölçülenlerin en küçüğü alınır
                _cvs = [v for v in (ip_aggregates[ip_stat.ip].get("raw_cv"), getattr(ip_stat, "raw_cv", None)) if v is not None]
                ip_aggregates[ip_stat.ip]["raw_cv"] = min(_cvs) if _cvs else None
                # Kayan pencere ölçümleri: pencereler kronolojik sıradadır, en güncel değer kalır
                for _k, _a in (("win_req_count", "win_req_count"), ("win_401", "win_401"), ("win_404", "win_404"),
                               ("win_unique_404_paths", "win_unique_404_paths"), ("win_unique_paths", "win_unique_paths"),
                               ("win_peak_5s", "win_peak_5s"), ("win_avg_bytes", "win_avg_bytes"),
                               ("win_sens_hits", "win_sens_hits"), ("win_flow_cv", "win_flow_cv"), ("win_flow_n", "win_flow_n")):
                    ip_aggregates[ip_stat.ip][_k] = getattr(ip_stat, _a, None)
                ip_aggregates[ip_stat.ip]["unique_endpoints"] = max(
                    ip_aggregates[ip_stat.ip]["unique_endpoints"],
                    getattr(ip_stat, "unique_endpoints_count", 0)
                )
                if getattr(ip_stat, "is_periodic", False):
                    ip_aggregates[ip_stat.ip]["is_periodic"] = True
                    ip_aggregates[ip_stat.ip]["beaconing_score"] = max(
                        ip_aggregates[ip_stat.ip]["beaconing_score"],
                        getattr(ip_stat, "beaconing_score", 0.0)
                    )

            for ep, count in w.endpoints.items():
                endpoint_aggregates[ep] = endpoint_aggregates.get(ep, 0) + count

        sorted_top_ips = sorted(ip_aggregates.values(), key=lambda x: (x.get("win_req_count") or 0, x["req_count"]), reverse=True)[:5]
        for item in sorted_top_ips:
            cnt = item["req_count"]
            item["share_pct"] = round((cnt / total_reqs) * 100, 1) if total_reqs > 0 else 0.0
            item["avg_bytes"] = round(item["total_bytes"] / cnt, 1) if cnt > 0 else 0.0

        sorted_top_eps = dict(sorted(endpoint_aggregates.items(), key=lambda x: x[1], reverse=True)[:5])

        # Dynamic Exfiltration Policy: 5x baseline threshold OR access to configured sensitive endpoints
        exfil_thresh = max(getattr(self, "baseline_payload_bytes", 1500.0) * 5.0, 20000.0)
        has_sensitive_traffic = any(sep in endpoint_aggregates and endpoint_aggregates[sep] > 0 for sep in SENSITIVE_ENDPOINTS)

        beaconing_ips = [item["ip"] for item in sorted_top_ips if item["is_periodic"] and item["ip"] not in ALLOWLIST]
        exfiltration_ips = [
            item["ip"] for item in sorted_top_ips
            if item["ip"] not in ALLOWLIST and (
                item.get("avg_bytes", 0) >= exfil_thresh or
                (has_sensitive_traffic and item.get("avg_bytes", 0) >= 8000.0)
            )
        ]
        lateral_ips = [item["ip"] for item in sorted_top_ips if item.get("unique_endpoints", 0) >= 4 and item["ip"] not in ALLOWLIST]

        behavior_notes = []
        if beaconing_ips:
            behavior_notes.append(f"Sabit Aralıklı Beaconing İpucu: {', '.join(beaconing_ips)}")
        if exfiltration_ips:
            behavior_notes.append(f"Yüksek Hacimli Veri Çekimi (Exfiltration): {', '.join(exfiltration_ips)}")
        if lateral_ips:
            behavior_notes.append(f"Geniş Dizin/Uç Nokta Taraması (Yanal Hareket): {', '.join(lateral_ips)}")

        behavior_str = (" | " + "; ".join(behavior_notes)) if behavior_notes else ""

        summary_text = (
            f"Son {len(windows)} pencerede ({total_duration}s) toplam {total_reqs} istek. "
            f"Ortalama RPS: {avg_rps}, Zirve RPS: {peak_rps}. "
            f"Ortalama Hata Oranı: %{int(avg_err * 100)}, Yetki Hatası Oranı: %{int(avg_auth * 100)}. "
            f"Tekil IP Sayısı: {len(ip_aggregates)}.{behavior_str}"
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
            "lateral_movement_ips": lateral_ips,
            "service_health": dict(self.service_health),
            "summary_text": summary_text
        }

    def get_memory_summary(self) -> str:
        """
        Ajan prompt'larına giren kısa hafıza özeti: aktif engeller ve son kararlar.
        """
        active_blocks = list(self.active_quarantines.keys())
        active_limits = list(self.active_rate_limits.keys())

        parts = []
        if active_blocks:
            parts.append(f"Aktif Gateway Engelleri: {', '.join(active_blocks[:5])}")
        else:
            parts.append("Aktif Gateway Engeli: Yok")

        if active_limits:
            parts.append(f"Aktif Hız Sınırları: {', '.join(active_limits[:5])}")

        if self.decision_history:
            recent_decisions = [
                f"{d.get('target', 'network')} -> {d.get('action', 'observe')} ({d.get('threat_type', 'NORMAL')})"
                for d in self.decision_history[-3:]
            ]
            parts.append(f"Son Kararlar: {'; '.join(recent_decisions)}")

        return " | ".join(parts)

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
        log_msg = f"[{entry.agent}] [{entry.level}] {entry.message}"
        if entry.level == "ALERT":
            logger.error(log_msg)
        elif entry.level == "WARN":
            logger.warning(log_msg)
        else:
            logger.info(log_msg)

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

    def add_rate_limit(self, target: str, ttl_seconds: int):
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

# Global shared instance
system_state = SystemState()
