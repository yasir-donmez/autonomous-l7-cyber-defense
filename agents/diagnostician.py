from typing import Dict, List, Optional
import numpy as np

from agents.behavior import is_protected
from agents.config import WINDOW_SIZE_SECONDS, NUM_FEATURES, SEQ_LEN
from agents.ml.features import extract_step_features
from agents.ml.inference import default_engine
from agents.ml.model import CLASS_NAMES
from agents.models import WindowStats, IndictmentReport
from agents.state import system_state

THREAT_PRIORITY = {
    "C2_EXFIL": 0,
    "L7_DOS": 1,
    "BRUTE_FORCE": 2,
    "WEB_SCAN": 3,
}


class DiagnosticianAgent:
    """
    Toplu (Batch) Derin Öğrenme Teşhis Ajanı:
      - Tek IP kör noktasını ortadan kaldırır; penceredeki tüm aktif (allowlist dışı)
        istemcilerin 8x24 sekans tensörlerini tek ileri geçişte CyberHybridNet'e aktarır.
      - Birden fazla saldırgan varsa tamamını öncelik sırasıyla raporlar.
    """

    def __init__(self, *args, **kwargs):
        pass

    def _empty_normal_report(self) -> IndictmentReport:
        return IndictmentReport(
            is_threat=False,
            threat_type="NORMAL",
            confidence=1.0,
            target_ip="",
            candidate_action="observe",
            forensic_evidence="Trafik tespit edilmedi",
            thought_process="Pencerede herhangi bir ağ trafiği tespit edilmedi, sistem beklemede.",
            class_probabilities={name: (1.0 if name == "NORMAL" else 0.0) for name in CLASS_NAMES},
            attention_weights=[round(1.0 / SEQ_LEN, 4)] * SEQ_LEN,
            attention_peak_step=1,
            key_features={},
            inference_latency_ms=0.0,
        )

    def _collect_candidate_vectors(
        self,
        current_window: Optional[WindowStats],
        traffic_summary: dict,
    ) -> Dict[str, List[np.ndarray]]:
        beh = getattr(system_state, "behavior", None) or {}
        tracker = beh.get("tracker")
        candidate_vectors: Dict[str, List[np.ndarray]] = {}

        # 1. Öncelik: 24s kayan pencere tamponundaki tüm aktif istemciler
        window_ips: List[str] = []
        if current_window and current_window.top_ips:
            window_ips = [s.ip for s in current_window.top_ips if s.ip]
        elif traffic_summary.get("top_ips"):
            window_ips = [item.get("ip", "") for item in traffic_summary["top_ips"] if item.get("ip")]

        if tracker is not None:
            active_map = tracker.get_active_step_vectors(exclude_protected=True)
            for ip in window_ips:
                if ip in active_map:
                    candidate_vectors[ip] = active_map[ip]
            for ip, vecs in active_map.items():
                if ip not in candidate_vectors:
                    candidate_vectors[ip] = vecs

        if candidate_vectors:
            return candidate_vectors

        # 2. Yedek: raw_requests_buffer veya özet WindowStats üzerinden vektör çıkar
        tot_req = traffic_summary.get("total_requests", 0)
        uniq_ips = traffic_summary.get("unique_ips_count", 1)
        dur = float(current_window.window_duration_seconds) if current_window else float(WINDOW_SIZE_SECONDS)

        for ip in window_ips:
            if not ip or is_protected(ip):
                continue
            raw_reqs = [
                r for r in getattr(system_state, "raw_requests_buffer", [])
                if (r.get("remote_addr") == ip or str(r.get("x_forwarded_for", "")).split(",")[0].strip() == ip)
            ]
            if raw_reqs:
                vec = extract_step_features(
                    raw_reqs,
                    duration=dur,
                    global_total_reqs=tot_req or len(raw_reqs),
                    global_unique_ips=uniq_ips,
                )
                candidate_vectors[ip] = [vec]
            elif current_window and current_window.top_ips:
                top_stat = next((s for s in current_window.top_ips if s.ip == ip), None)
                if top_stat is not None:
                    vec = np.zeros(NUM_FEATURES, dtype=np.float32)
                    d_sec = max(dur, 1.0)
                    vec[0] = top_stat.req_count / d_sec
                    vec[1] = float(getattr(top_stat, "win_peak_5s", top_stat.req_count))
                    vec[2] = 1.0 / max(vec[0], 0.05)
                    vec[4] = float(getattr(top_stat, "raw_cv", 0.0) or 0.0)
                    vec[5] = float(getattr(top_stat, "beaconing_score", 0.0) or 0.0)
                    vec[6] = 1.0 if top_stat.auth_fail_count > 0 else 0.0
                    vec[7] = max(0.0, (top_stat.req_count - top_stat.error_count) / max(top_stat.req_count, 1))
                    vec[8] = top_stat.auth_fail_count / max(top_stat.req_count, 1)
                    vec[10] = max(0.0, (top_stat.error_count - top_stat.auth_fail_count) / max(top_stat.req_count, 1))
                    vec[12] = top_stat.unique_endpoints_count / max(top_stat.req_count, 1)
                    vec[13] = float(getattr(top_stat, "win_unique_404_paths", 0)) / max(top_stat.unique_endpoints_count, 1)
                    vec[14] = float(getattr(top_stat, "avg_bytes", 0.0) or 0.0)
                    vec[15] = float(getattr(top_stat, "win_sens_hits", 0)) / 5.0
                    vec[17] = top_stat.req_count / max(current_window.total_requests, 1)
                    vec[18] = min(current_window.unique_ips / 50.0, 1.0)
                    candidate_vectors[ip] = [vec]

        return candidate_vectors

    def analyze_window(
        self,
        current_window: Optional[WindowStats] = None,
        traffic_summary: Optional[dict] = None,
    ) -> List[IndictmentReport]:
        """
        Penceredeki tüm aktif istemcileri toplu olarak değerlendirir ve
        tespit edilen tehditlerin tamamını (tehdit yoksa tekil NORMAL/FLASH_CROWD raporu) döner.
        """
        if traffic_summary is None:
            if current_window and current_window.total_requests > 0:
                tot = current_window.total_requests
                traffic_summary = {
                    "total_requests": tot,
                    "avg_rps": round(current_window.req_per_sec, 1),
                    "peak_rps": round(current_window.req_per_sec, 1),
                    "avg_error_rate": round(current_window.error_rate, 2),
                    "avg_auth_fail_rate": round(current_window.auth_fail_rate, 2),
                    "unique_ips_count": current_window.unique_ips,
                    "top_ips": [
                        {"ip": ip.ip, "req_count": ip.req_count}
                        for ip in current_window.top_ips[:15]
                    ],
                }
            else:
                traffic_summary = system_state.get_traffic_summary()

        if traffic_summary.get("total_requests", 0) == 0 and (current_window is None or current_window.total_requests == 0):
            return [self._empty_normal_report()]

        candidate_vectors = self._collect_candidate_vectors(current_window, traffic_summary)
        if not candidate_vectors:
            return [self._empty_normal_report()]

        reports = default_engine.evaluate_batch(candidate_vectors)
        threats = [r for r in reports if r.is_threat]

        if threats:
            threats.sort(key=lambda r: (THREAT_PRIORITY.get(r.threat_type, 9), -r.confidence))
            for rep in threats:
                system_state.log_thought(
                    "ANALİST",
                    f"🧠 [CyberHybridNet]: [{rep.threat_type}] (%{int(rep.confidence*100)} güven) ➔ Hedef: {rep.target_ip} | {rep.forensic_evidence}",
                    level="ALERT",
                )
            return threats

        flash_reports = [r for r in reports if r.threat_type == "FLASH_CROWD"]
        chosen = max(flash_reports, key=lambda r: r.confidence) if flash_reports else max(reports, key=lambda r: r.confidence)
        system_state.log_thought(
            "ANALİST",
            f"🧠 [CyberHybridNet]: [{chosen.threat_type}] (%{int(chosen.confidence*100)} güven) ➔ {chosen.forensic_evidence}",
            level="INFO",
        )
        return [chosen]

    def analyze(
        self,
        current_window: Optional[WindowStats] = None,
        traffic_summary: Optional[dict] = None,
    ) -> IndictmentReport:
        """Birincil teşhis raporunu döner (tekil çağrılarla tam geriye uyumlu)."""
        return self.analyze_window(current_window=current_window, traffic_summary=traffic_summary)[0]
