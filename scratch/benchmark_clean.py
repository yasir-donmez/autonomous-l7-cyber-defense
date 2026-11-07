import os
import sys
import json
import time

sys.stdout.reconfigure(encoding='utf-8', errors='replace')
sys.path.insert(0, os.path.abspath("."))
os.environ["OLLAMA_BASE_URL"] = "http://localhost:11434"

from agents.diagnostician import DiagnosticianAgent
from agents.state import system_state

# Reset state
system_state.reset_for_test()
system_state.baseline_rps = 2.0  # Live baseline is ~2.0 req/s

# 1. TEMİZ TRAFİK (Döngü #5: 53 istek, 1.8 RPS, 4 IP, 5% hata)
clean_summary = {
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

system_state.behavior = {
    "findings": [],
    "flash_crowd": None,
    "global": {"total": 53, "unique_sources": 4, "top_share": 0.472, "total_peak_5s": 5, "error_rate": 0.05},
    "snapshot": {
        "198.51.100.124": {"n": 25, "n_200": 25, "n_401": 0, "n_404": 0, "n_err": 0, "paths": ["/orders"], "avg_bytes": 4200.0, "peak_5s": 4, "beacon": None, "all_req_cv": 0.45},
        "198.51.100.110": {"n": 15, "n_200": 15, "n_401": 0, "n_404": 0, "n_err": 0, "paths": ["/orders"], "avg_bytes": 4200.0, "peak_5s": 3, "beacon": None, "all_req_cv": 0.52},
        "198.51.100.115": {"n": 10, "n_200": 9, "n_401": 0, "n_404": 1, "n_err": 1, "paths": ["/orders", "/catalog"], "avg_bytes": 3800.0, "peak_5s": 2, "beacon": None, "all_req_cv": 0.60},
        "198.51.100.102": {"n": 3, "n_200": 2, "n_401": 0, "n_404": 1, "n_err": 1, "paths": ["/orders", "/unknown"], "avg_bytes": 3000.0, "peak_5s": 1, "beacon": None, "all_req_cv": None}
    }
}

agent = DiagnosticianAgent(base_url="http://localhost:11434", model="qwen3:4b")

# Warm up
print("Model ısıtılıyor...")
t_w = time.time()
agent._call_ollama("Isınma çağrısı")
print(f"Model ısındı ({round(time.time() - t_w, 2)}s).")

print("=== TEMİZ TRAFİK (DÖNGÜ #5) 5 TEKRAR BAŞLIYOR ===")
for i in range(1, 6):
    t0 = time.time()
    rep = agent.analyze(traffic_summary=clean_summary)
    dur = round(time.time() - t0, 2)
    tool_cnt = len(rep.tool_calls)
    steps_cnt = len(rep.react_steps)
    print(f"Koşu #{i}: Teşhis={rep.threat_type} | Eylem={rep.candidate_action} | Süre={dur}s | Adım={steps_cnt} | Araç={tool_cnt}")
    if rep.react_steps:
        print(f"   Düşünce: {rep.react_steps[-1].thought}")
