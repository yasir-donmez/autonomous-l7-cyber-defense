from typing import Optional
import numpy as np

from agents.config import (
    ALLOWLIST,
    SENSITIVE_ENDPOINTS,
    WINDOW_SIZE_SECONDS,
    NUM_FEATURES
)
from agents.models import WindowStats, IndictmentReport
from agents.state import system_state
from agents.ml.inference import default_engine
from agents.ml.features import extract_step_features


class DiagnosticianAgent:
    """
    Kıdemli Siber Tehdit Analisti Ajanı:

    Mimari & Görev:
      - E-ticaret mikroservis telemetrisini ve istemci matrisini inceler.
      - 24 boyutlu ve 8 adımlık sekans tensörlerini CyberHybridNet derin öğrenme
        modeline (1D-CNN + BiLSTM + Attention) aktararak teşhis raporu (IndictmentReport) üretir.
      - Çıkarım sonucunda Softmax sınıf olasılıkları, attention ağırlıkları ve adli öznitelikler döner.
    """

    def __init__(self, *args, **kwargs):
        pass

    def analyze(self, current_window: Optional[WindowStats] = None, traffic_summary: Optional[dict] = None) -> IndictmentReport:
        """
        Telemetri verilerini ve istemci matrisini derleyerek CyberHybridNet çıkarımını yürütür.
        """
        if traffic_summary is None:
            if current_window and current_window.total_requests > 0:
                tot = current_window.total_requests
                beaconing_ips = [
                    ip.ip for ip in current_window.top_ips
                    if getattr(ip, "is_periodic", False) and getattr(ip, "beaconing_score", 0.0) >= 0.70
                ]
                dyn_exfil = max(getattr(system_state, "baseline_payload_bytes", 1500.0) * 5.0, 20000.0)
                has_sens = any(sep in current_window.endpoints for sep in SENSITIVE_ENDPOINTS)
                exfiltration_ips = [
                    ip.ip for ip in current_window.top_ips
                    if ip.ip not in ALLOWLIST and (
                        getattr(ip, "avg_bytes", 0.0) >= dyn_exfil or
                        (has_sens and getattr(ip, "avg_bytes", 0.0) >= 8000.0)
                    )
                ]
                traffic_summary = {
                    "total_requests": tot,
                    "avg_rps": round(current_window.req_per_sec, 1),
                    "peak_rps": round(current_window.req_per_sec, 1),
                    "avg_error_rate": round(current_window.error_rate, 2),
                    "avg_auth_fail_rate": round(current_window.auth_fail_rate, 2),
                    "unique_ips_count": current_window.unique_ips,
                    "top_ips": [
                        {
                            "ip": ip.ip,
                            "req_count": ip.req_count,
                            "share_pct": round((ip.req_count / tot) * 100, 1) if tot > 0 else 0.0,
                            "auth_fail_count": ip.auth_fail_count,
                            "error_count": ip.error_count,
                            "total_bytes": getattr(ip, "total_bytes", 0),
                            "avg_bytes": getattr(ip, "avg_bytes", 0.0),
                            "beaconing_score": getattr(ip, "beaconing_score", 0.0),
                            "is_periodic": getattr(ip, "is_periodic", False)
                        }
                        for ip in current_window.top_ips[:5]
                    ],
                    "beaconing_ips": beaconing_ips,
                    "exfiltration_ips": exfiltration_ips,
                    "lateral_movement_ips": [],
                    "top_endpoints": current_window.endpoints,
                    "service_health": dict(system_state.service_health),
                    "summary_text": f"Mevcut pencerede {tot} istek ({current_window.req_per_sec:.1f} req/s), {current_window.unique_ips} IP."
                }
            else:
                traffic_summary = system_state.get_traffic_summary()

        # Hiç trafik yoksa bekleme modunda kararlı NORMAL raporu dön
        if traffic_summary.get("total_requests", 0) == 0 and (current_window is None or current_window.total_requests == 0):
            return IndictmentReport(
                is_threat=False,
                threat_type="NORMAL",
                confidence=1.0,
                target_ip="",
                candidate_action="observe",
                forensic_evidence="Trafik tespit edilmedi",
                thought_process="Pencerede herhangi bir ağ trafiği tespit edilmedi, sistem beklemede.",
                class_probabilities={"NORMAL": 1.0, "FLASH_CROWD": 0.0, "DOS": 0.0, "BRUTEFORCE": 0.0, "SCANNING": 0.0, "MALWARE": 0.0},
                attention_weights=[0.125] * 8,
                attention_peak_step=1,
                key_features={},
                inference_latency_ms=0.0
            )

        # Telemetri bağlamı için en aktif IP
        candidate_ip = ""
        if current_window and current_window.top_ips:
            candidate_ip = current_window.top_ips[0].ip
        elif traffic_summary.get("top_ips"):
            candidate_ip = traffic_summary["top_ips"][0].get("ip", "")

        # CyberHybridNet Derin Öğrenme Modeli ile Çıkarsama
        uniq_ips = traffic_summary.get("unique_ips_count", 1)
        tot_req = traffic_summary.get("total_requests", 0)

        beh = getattr(system_state, "behavior", None) or {}
        tracker = beh.get("tracker")
        step_vectors = []
        if tracker and hasattr(tracker, "step_vectors") and candidate_ip in tracker.step_vectors:
            step_vectors = list(tracker.step_vectors[candidate_ip])
        elif tracker and hasattr(tracker, "get_ip_sequence"):
            seq = tracker.get_ip_sequence(candidate_ip)
            step_vectors = [seq[i] for i in range(len(seq))]

        if not step_vectors:
            raw_reqs = [
                r for r in getattr(system_state, "raw_requests", [])
                if (r.get("remote_addr") == candidate_ip or str(r.get("x_forwarded_for", "")).split(",")[0].strip() == candidate_ip)
            ]
            if raw_reqs:
                dur = float(current_window.window_duration_seconds) if current_window else float(WINDOW_SIZE_SECONDS)
                vec = extract_step_features(
                    raw_reqs,
                    duration=dur,
                    global_total_reqs=tot_req or len(raw_reqs),
                    global_unique_ips=uniq_ips
                )
                step_vectors = [vec]
            elif current_window and current_window.top_ips:
                top_stat = next((s for s in current_window.top_ips if s.ip == candidate_ip), current_window.top_ips[0])
                vec = np.zeros(NUM_FEATURES, dtype=np.float32)
                dur = max(float(current_window.window_duration_seconds), 1.0)
                vec[0] = top_stat.req_count / dur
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
                step_vectors = [vec]

        report = default_engine.evaluate_ip(candidate_ip, step_vectors)

        # Flash Crowd Küresel Ağ Durumu Doğrulaması:
        is_fc_global = False
        if current_window and current_window.unique_ips >= 8 and current_window.error_rate <= 0.05 and (current_window.total_requests >= 40 or current_window.req_per_sec >= 12.0):
            top_share = (current_window.top_ips[0].req_count / current_window.total_requests) if (current_window.top_ips and current_window.total_requests > 0) else 0.0
            if top_share <= 0.35:
                is_fc_global = True
        elif traffic_summary and traffic_summary.get("unique_ips_count", 0) >= 8 and traffic_summary.get("avg_error_rate", 1.0) <= 0.05 and (traffic_summary.get("total_requests", 0) >= 40 or traffic_summary.get("avg_rps", 0) >= 12.0):
            top_share = (traffic_summary["top_ips"][0].get("share_pct", 0.0) / 100.0) if traffic_summary.get("top_ips") else 0.0
            if top_share <= 0.35:
                is_fc_global = True

        if report.threat_type in ["NORMAL", "FLASH_CROWD"] and is_fc_global:
            report.threat_type = "FLASH_CROWD"
            report.is_threat = False
            report.target_ip = ""
            report.candidate_action = "observe"
            report.forensic_evidence = f"{current_window.unique_ips if current_window else uniq_ips} tekil IP üzerinden dağıtık ve dengeli meşru indirim izdihamı (Flash Crowd)"
            report.thought_process = "CyberHybridNet ve Küresel Telemetri: Dağıtık meşru indirim izdihamı (Flash Crowd) doğrulandı. Masum kullanıcı trafiği korunuyor."

        system_state.log_thought(
            "ANALİST",
            f"🧠 [CyberHybridNet]: [{report.threat_type}] (%{int(report.confidence*100)} güven) ➔ Hedef: {report.target_ip or 'Yok'} | {report.forensic_evidence}",
            level="ALERT" if report.is_threat else "INFO"
        )
        return report
