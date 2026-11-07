import os
import sys
import json
import time

sys.stdout.reconfigure(encoding='utf-8', errors='replace')
sys.path.insert(0, os.path.abspath("."))
os.environ["OLLAMA_BASE_URL"] = "http://localhost:11434"

from agents.diagnostician import DiagnosticianAgent
from agents.state import system_state
from agents.models import WindowStats, IPStats

# Reset state
system_state.reset_for_test()

# Setup simulated clean traffic matching Loop #5
# 10 windows, 53 requests, 1.8 RPS, 4 IPs, 5% error (ImperfectCustomer breaking link)
mock_traffic_summary = {
    "window_count": 10,
    "total_requests": 53,
    "avg_rps": 1.8,
    "peak_rps": 2.5,
    "avg_error_rate": 0.05,
    "avg_auth_fail_rate": 0.0,
    "unique_ips_count": 4,
    "top_ips": [
        {"ip": "198.51.100.124", "req_count": 25, "share_pct": 47.2, "auth_fail_count": 0, "error_count": 0},
        {"ip": "198.51.100.110", "req_count": 15, "share_pct": 28.3, "auth_fail_count": 0, "error_count": 0},
        {"ip": "198.51.100.115", "req_count": 10, "share_pct": 18.9, "auth_fail_count": 0, "error_count": 1},
        {"ip": "198.51.100.102", "req_count": 3, "share_pct": 5.7, "auth_fail_count": 0, "error_count": 1}
    ],
    "top_endpoints": {"/orders": 48, "/catalog": 3, "/unknown": 2},
    "service_health": {"auth-service": True, "order-service": True, "payment-service": True, "payment-backup": True}
}

# Put mock raw requests in system_state buffer for tools to inspect
now = time.time()
raw_entries = []
for i in range(25):
    raw_entries.append({
        "time_local": "2026-11-05T03:45:50+00:00",
        "remote_addr": "172.18.0.2",
        "http_x_forwarded_for": "198.51.100.124",
        "request_method": "GET" if i % 4 != 0 else "POST",
        "request_uri": "/orders",
        "status": 200,
        "bytes_sent": 4200,
        "request_time": 0.025,
        "http_user_agent": "Mozilla/5.0 Macintosh Intel Mac OS X 10_15_7 AppleWebKit/605.1.15"
    })
system_state.add_raw_requests(raw_entries)

# Add behavior tracker snapshot
system_state.behavior = {
    "findings": [],
    "flash_crowd": None,
    "global": {"total": 53, "unique_sources": 4, "top_share": 0.472, "total_peak_5s": 5, "error_rate": 0.05},
    "snapshot": {
        "198.51.100.124": {
            "n": 25, "n_200": 25, "n_401": 0, "n_404": 0, "n_err": 0,
            "unique_paths": 1, "unique_404_paths": 0, "paths": ["/orders"],
            "total_bytes": 105000, "avg_bytes": 4200.0, "peak_5s": 4,
            "sens_hits": 0, "sens_avg_bytes": 0.0, "beacon": None,
            "all_req_cv": 0.45, "all_req_cv_intervals": 24
        },
        "198.51.100.110": {
            "n": 15, "n_200": 15, "n_401": 0, "n_404": 0, "n_err": 0,
            "unique_paths": 1, "unique_404_paths": 0, "paths": ["/orders"],
            "total_bytes": 63000, "avg_bytes": 4200.0, "peak_5s": 3,
            "sens_hits": 0, "sens_avg_bytes": 0.0, "beacon": None,
            "all_req_cv": 0.52, "all_req_cv_intervals": 14
        },
        "198.51.100.115": {
            "n": 10, "n_200": 9, "n_401": 0, "n_404": 1, "n_err": 1,
            "unique_paths": 2, "unique_404_paths": 1, "paths": ["/orders", "/catalog"],
            "total_bytes": 38000, "avg_bytes": 3800.0, "peak_5s": 2,
            "sens_hits": 0, "sens_avg_bytes": 0.0, "beacon": None,
            "all_req_cv": 0.60, "all_req_cv_intervals": 9
        },
        "198.51.100.102": {
            "n": 3, "n_200": 2, "n_401": 0, "n_404": 1, "n_err": 1,
            "unique_paths": 2, "unique_404_paths": 1, "paths": ["/orders", "/unknown"],
            "total_bytes": 9000, "avg_bytes": 3000.0, "peak_5s": 1,
            "sens_hits": 0, "sens_avg_bytes": 0.0, "beacon": None,
            "all_req_cv": None, "all_req_cv_intervals": 2
        }
    }
}

agent = DiagnosticianAgent(base_url="http://localhost:11434", model="qwen3:4b")

print("=== 3 TEKRARLI TEST BAŞLATILIYOR ===")
results = []
for run_id in range(1, 4):
    t0 = time.time()
    report = agent.analyze(traffic_summary=mock_traffic_summary)
    dur = round(time.time() - t0, 2)
    
    run_info = {
        "run_id": run_id,
        "duration_s": dur,
        "threat_type": report.threat_type,
        "candidate_action": report.candidate_action,
        "target_ip": report.target_ip,
        "steps_count": len(report.react_steps),
        "steps": []
    }
    for s in report.react_steps:
        run_info["steps"].append({
            "step": s.step_number,
            "thought": s.thought,
            "action": s.action,
            "action_input": s.action_input
        })
    results.append(run_info)
    print(f"\n--- ÇALIŞTIRMA #{run_id} ({dur}s) ---")
    raw_threat = report.react_steps[-1].action_input.get('threat_type') if report.react_steps else 'YOK'
    print(f"LLM Ham Kararı: {raw_threat} | Nihai Rapor: {report.threat_type} | Eylem: {report.candidate_action} | Adım: {len(report.react_steps)}")
    for s in report.react_steps:
        print(f"  Adım {s.step_number}: [{s.action}] -> {s.thought}")

with open("scratch/run_results.json", "w", encoding="utf-8") as f:
    json.dump(results, f, ensure_ascii=False, indent=2)

print("\nSonuçlar scratch/run_results.json dosyasına kaydedildi.")
