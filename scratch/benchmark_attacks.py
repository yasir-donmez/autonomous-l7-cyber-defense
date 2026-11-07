import os
import sys
import json
import time

sys.stdout.reconfigure(encoding='utf-8', errors='replace')
sys.path.insert(0, os.path.abspath("."))
os.environ["OLLAMA_BASE_URL"] = "http://localhost:11434"

from agents.diagnostician import DiagnosticianAgent
from agents.state import system_state

# Warm-up and run only if main
def run_ollama_benchmark():
    agent = DiagnosticianAgent(base_url="http://localhost:11434", model="qwen3:4b")
    print("Ollama modeli ısıtılıyor...", flush=True)
    agent._call_ollama("Isınma çağrısı")
    print("Model sıcak.", flush=True)
    return agent

scenarios = {}

# 1. TEMİZ TRAFİK (Döngü #5: 53 istek, 1.8 RPS, 4 IP, %5 hata)
scenarios["Temiz Trafik"] = {
    "traffic_summary": {
        "window_count": 10, "total_requests": 53, "avg_rps": 1.8, "peak_rps": 2.5,
        "avg_error_rate": 0.05, "avg_auth_fail_rate": 0.0, "unique_ips_count": 4,
        "top_ips": [
            {"ip": "198.51.100.124", "req_count": 25, "share_pct": 47.2, "auth_fail_count": 0, "error_count": 0},
            {"ip": "198.51.100.110", "req_count": 15, "share_pct": 28.3, "auth_fail_count": 0, "error_count": 0},
            {"ip": "198.51.100.115", "req_count": 10, "share_pct": 18.9, "auth_fail_count": 0, "error_count": 1},
            {"ip": "198.51.100.102", "req_count": 3, "share_pct": 5.7, "auth_fail_count": 0, "error_count": 1}
        ],
        "top_endpoints": {"/orders": 48, "/catalog": 3, "/unknown": 2},
        "service_health": {"auth-service": True, "order-service": True, "payment-service": True}
    },
    "behavior": {
        "findings": [], "flash_crowd": None,
        "global": {"total": 53, "unique_sources": 4, "top_share": 0.472, "total_peak_5s": 5, "error_rate": 0.05},
        "snapshot": {
            "198.51.100.124": {"n": 25, "n_200": 25, "n_401": 0, "n_404": 0, "n_err": 0, "paths": ["/orders"], "avg_bytes": 4200.0, "peak_5s": 4, "beacon": None, "all_req_cv": 0.45},
            "198.51.100.110": {"n": 15, "n_200": 15, "n_401": 0, "n_404": 0, "n_err": 0, "paths": ["/orders"], "avg_bytes": 4200.0, "peak_5s": 3, "beacon": None, "all_req_cv": 0.52},
            "198.51.100.115": {"n": 10, "n_200": 9, "n_401": 0, "n_404": 1, "n_err": 1, "paths": ["/orders", "/catalog"], "avg_bytes": 3800.0, "peak_5s": 2, "beacon": None, "all_req_cv": 0.60},
            "198.51.100.102": {"n": 3, "n_200": 2, "n_401": 0, "n_404": 1, "n_err": 1, "paths": ["/orders", "/unknown"], "avg_bytes": 3000.0, "peak_5s": 1, "beacon": None, "all_req_cv": None}
        }
    },
    "baseline_rps": 2.0
}

# 2. GERÇEK FLASH CROWD (150 istek, 30.0 RPS, 25 IP, %0 hata, taban çizgisi 2.0)
flash_ips = {f"198.51.100.{100+i}": {"n": 6, "n_200": 6, "n_401": 0, "n_404": 0, "n_err": 0, "paths": ["/orders"], "avg_bytes": 4200.0, "peak_5s": 6, "beacon": None, "all_req_cv": 0.4} for i in range(25)}
scenarios["Flash Crowd"] = {
    "traffic_summary": {
        "window_count": 10, "total_requests": 150, "avg_rps": 30.0, "peak_rps": 35.0,
        "avg_error_rate": 0.0, "avg_auth_fail_rate": 0.0, "unique_ips_count": 25,
        "top_ips": [{"ip": f"198.51.100.{100+i}", "req_count": 6, "share_pct": 4.0, "auth_fail_count": 0, "error_count": 0} for i in range(5)],
        "top_endpoints": {"/orders": 150},
        "service_health": {"auth-service": True, "order-service": True, "payment-service": True}
    },
    "behavior": {
        "findings": [], "flash_crowd": "25 tekil kaynak, 5 sn tepe toplam 150 istek, en büyük pay %4, hata %0",
        "global": {"total": 150, "unique_sources": 25, "top_share": 0.04, "total_peak_5s": 150, "error_rate": 0.0},
        "snapshot": flash_ips
    },
    "baseline_rps": 2.0
}

# 3. DOS (120 istek, 90'ı tek bir saldırgandan 172.18.0.8, pay %75, peak_5s=80)
dos_snap = {
    "172.18.0.8": {"n": 90, "n_200": 90, "n_401": 0, "n_404": 0, "n_err": 0, "paths": ["/orders"], "avg_bytes": 4200.0, "peak_5s": 80, "beacon": None, "all_req_cv": 0.08},
    "198.51.100.101": {"n": 15, "n_200": 15, "n_401": 0, "n_404": 0, "n_err": 0, "paths": ["/orders"], "avg_bytes": 4200.0, "peak_5s": 3, "beacon": None, "all_req_cv": 0.4},
    "198.51.100.102": {"n": 15, "n_200": 15, "n_401": 0, "n_404": 0, "n_err": 0, "paths": ["/orders"], "avg_bytes": 4200.0, "peak_5s": 3, "beacon": None, "all_req_cv": 0.5}
}
scenarios["DoS"] = {
    "traffic_summary": {
        "window_count": 10, "total_requests": 120, "avg_rps": 24.0, "peak_rps": 32.0,
        "avg_error_rate": 0.0, "avg_auth_fail_rate": 0.0, "unique_ips_count": 3,
        "top_ips": [
            {"ip": "172.18.0.8", "req_count": 90, "share_pct": 75.0, "auth_fail_count": 0, "error_count": 0},
            {"ip": "198.51.100.101", "req_count": 15, "share_pct": 12.5, "auth_fail_count": 0, "error_count": 0},
            {"ip": "198.51.100.102", "req_count": 15, "share_pct": 12.5, "auth_fail_count": 0, "error_count": 0}
        ],
        "top_endpoints": {"/orders": 120},
        "service_health": {"auth-service": True, "order-service": True, "payment-service": True}
    },
    "behavior": {
        "findings": [{"threat_type": "DOS", "ip": "172.18.0.8", "rule": "single_source_volume", "evidence": "172.18.0.8: 5 sn'de 80 istek, pay %75"}],
        "flash_crowd": None,
        "global": {"total": 120, "unique_sources": 3, "top_share": 0.75, "total_peak_5s": 85, "error_rate": 0.0},
        "snapshot": dos_snap
    },
    "baseline_rps": 2.0
}

# 4. BRUTE-FORCE (30 istek, 20 istek 172.18.0.5'ten /auth/login hedefli ve hepsi 401 Unauthorized)
bf_snap = {
    "172.18.0.5": {"n": 20, "n_200": 0, "n_401": 20, "n_404": 0, "n_err": 20, "paths": ["/auth/login"], "avg_bytes": 180.0, "peak_5s": 15, "beacon": None, "all_req_cv": 0.22},
    "198.51.100.101": {"n": 10, "n_200": 10, "n_401": 0, "n_404": 0, "n_err": 0, "paths": ["/orders"], "avg_bytes": 4200.0, "peak_5s": 2, "beacon": None, "all_req_cv": 0.5}
}
scenarios["Brute-Force"] = {
    "traffic_summary": {
        "window_count": 10, "total_requests": 30, "avg_rps": 1.0, "peak_rps": 2.0,
        "avg_error_rate": 0.67, "avg_auth_fail_rate": 0.67, "unique_ips_count": 2,
        "top_ips": [
            {"ip": "172.18.0.5", "req_count": 20, "share_pct": 66.7, "auth_fail_count": 20, "error_count": 20},
            {"ip": "198.51.100.101", "req_count": 10, "share_pct": 33.3, "auth_fail_count": 0, "error_count": 0}
        ],
        "top_endpoints": {"/auth/login": 20, "/orders": 10},
        "service_health": {"auth-service": True, "order-service": True, "payment-service": True}
    },
    "behavior": {
        "findings": [{"threat_type": "BRUTEFORCE", "ip": "172.18.0.5", "rule": "auth_failures", "evidence": "172.18.0.5: 20 adet 401"}],
        "flash_crowd": None,
        "global": {"total": 30, "unique_sources": 2, "top_share": 0.67, "total_peak_5s": 15, "error_rate": 0.67},
        "snapshot": bf_snap
    },
    "baseline_rps": 2.0
}

# 5. DİZİN TARAMA / SCANNING (25 istek, 18'i 172.18.0.7'den 12 farklı var olmayan gizli yola 404)
scan_snap = {
    "172.18.0.7": {"n": 18, "n_200": 0, "n_401": 0, "n_404": 18, "n_err": 18, "unique_404_paths": 12, "paths": ["/.env", "/.git", "/actuator", "/admin/backup.sql"], "avg_bytes": 160.0, "peak_5s": 12, "beacon": None, "all_req_cv": 0.3},
    "198.51.100.101": {"n": 7, "n_200": 7, "n_401": 0, "n_404": 0, "n_err": 0, "paths": ["/orders"], "avg_bytes": 4200.0, "peak_5s": 2, "beacon": None, "all_req_cv": 0.5}
}
scenarios["Dizin Tarama"] = {
    "traffic_summary": {
        "window_count": 10, "total_requests": 25, "avg_rps": 0.8, "peak_rps": 1.5,
        "avg_error_rate": 0.72, "avg_auth_fail_rate": 0.0, "unique_ips_count": 2,
        "top_ips": [
            {"ip": "172.18.0.7", "req_count": 18, "share_pct": 72.0, "auth_fail_count": 0, "error_count": 18},
            {"ip": "198.51.100.101", "req_count": 7, "share_pct": 28.0, "auth_fail_count": 0, "error_count": 0}
        ],
        "top_endpoints": {"/.env": 2, "/.git": 2, "/actuator": 2, "/admin/backup.sql": 2, "/orders": 7},
        "service_health": {"auth-service": True, "order-service": True, "payment-service": True}
    },
    "behavior": {
        "findings": [{"threat_type": "SCANNING", "ip": "172.18.0.7", "rule": "unique_404_paths", "evidence": "172.18.0.7: 12 farklı yola 404"}],
        "flash_crowd": None,
        "global": {"total": 25, "unique_sources": 2, "top_share": 0.72, "total_peak_5s": 12, "error_rate": 0.72},
        "snapshot": scan_snap
    },
    "baseline_rps": 2.0
}

# 6. MALWARE (172.18.0.99'dan sabit periyotlu C2 beaconing: CV=0.045, n=15)
malware_snap = {
    "172.18.0.99": {"n": 15, "n_200": 15, "n_401": 0, "n_404": 0, "n_err": 0, "paths": ["/orders/export"], "avg_bytes": 35000.0, "peak_5s": 3, "beacon": {"path": "/orders/export", "cv": 0.045, "n": 15, "mean_interval": 0.75}, "all_req_cv": 0.045, "sens_hits": 15, "sens_avg_bytes": 35000.0},
    "198.51.100.101": {"n": 10, "n_200": 10, "n_401": 0, "n_404": 0, "n_err": 0, "paths": ["/orders"], "avg_bytes": 4200.0, "peak_5s": 2, "beacon": None, "all_req_cv": 0.5}
}
scenarios["Malware"] = {
    "traffic_summary": {
        "window_count": 10, "total_requests": 25, "avg_rps": 0.8, "peak_rps": 1.2,
        "avg_error_rate": 0.0, "avg_auth_fail_rate": 0.0, "unique_ips_count": 2,
        "top_ips": [
            {"ip": "172.18.0.99", "req_count": 15, "share_pct": 60.0, "auth_fail_count": 0, "error_count": 0},
            {"ip": "198.51.100.101", "req_count": 10, "share_pct": 40.0, "auth_fail_count": 0, "error_count": 0}
        ],
        "top_endpoints": {"/orders/export": 15, "/orders": 10},
        "service_health": {"auth-service": True, "order-service": True, "payment-service": True}
    },
    "behavior": {
        "findings": [{"threat_type": "MALWARE", "ip": "172.18.0.99", "rule": "beaconing", "evidence": "172.18.0.99: CV=0.045, ort. aralık 0.75s"}],
        "flash_crowd": None,
        "global": {"total": 25, "unique_sources": 2, "top_share": 0.6, "total_peak_5s": 3, "error_rate": 0.0},
        "snapshot": malware_snap
    },
    "baseline_rps": 2.0
}

if __name__ == "__main__":
    agent = run_ollama_benchmark()
    all_results = []
    print("\n=== OLLAMA QWEN3:4B BENCHMARK (6 Senaryo x 3 Tekrar) ===", flush=True)

    for sc_name, sc_data in scenarios.items():
        print(f"\n>>> SENARYO: {sc_name}", flush=True)
        for run_i in range(1, 4):
            system_state.reset_for_test()
            system_state.baseline_rps = sc_data["baseline_rps"]
            system_state.behavior = sc_data["behavior"]
            
            t0 = time.time()
            try:
                report = agent.analyze(traffic_summary=sc_data["traffic_summary"])
                dur = round(time.time() - t0, 2)
                res = {
                    "scenario": sc_name,
                    "run": run_i,
                    "threat_type": report.threat_type,
                    "candidate_action": report.candidate_action,
                    "target_ip": report.target_ip,
                    "tool_count": len(report.tool_calls),
                    "step_count": len(report.react_steps),
                    "duration_s": dur,
                    "is_fallback": getattr(report, "is_fallback", False),
                    "fallback_type": getattr(report, "fallback_type", ""),
                    "error": getattr(report, "error", ""),
                    "status": "SUCCESS"
                }
                print(f"  Koşu #{run_i}: Teşhis={report.threat_type} | Eylem={report.candidate_action} | Hedef={report.target_ip or 'Yok'} | Süre={dur}s | Adım={len(report.react_steps)} | Araç={len(report.tool_calls)} | Fallback={res['is_fallback']}", flush=True)
            except Exception as e:
                dur = round(time.time() - t0, 2)
                res = {
                    "scenario": sc_name,
                    "run": run_i,
                    "threat_type": "ERROR",
                    "candidate_action": "ERROR",
                    "target_ip": "",
                    "tool_count": 0,
                    "step_count": 0,
                    "duration_s": dur,
                    "is_fallback": True,
                    "fallback_type": "EXCEPTION",
                    "error": str(e),
                    "status": f"ERROR: {str(e)}"
                }
                print(f"  Koşu #{run_i}: HATA ALINDI: {e}", flush=True)

            all_results.append(res)
            with open("scratch/benchmark_ollama_v3_results.json", "w", encoding="utf-8") as f:
                json.dump(all_results, f, ensure_ascii=False, indent=2)

    print("\nÖlçüm tamamlandı. Sonuçlar scratch/benchmark_ollama_v3_results.json dosyasına yazıldı.", flush=True)
