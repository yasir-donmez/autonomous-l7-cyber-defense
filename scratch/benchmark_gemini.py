import os
import sys
import json
import time

sys.stdout.reconfigure(encoding='utf-8', errors='replace')
sys.path.insert(0, os.path.abspath("."))
os.environ["LLM_PROVIDER"] = "gemini"
os.environ["GEMINI_MODEL"] = "gemini-3-flash-preview"

from agents.diagnostician import DiagnosticianAgent
from agents.state import system_state
from scratch.benchmark_attacks import scenarios

def run_mini_benchmark(output_file="scratch/gemini_benchmark_results.json"):
    print("=== GEMINI MİNİ BENCHMARK (6 Senaryo x 1 Koşu) ===", flush=True)
    
    agent = DiagnosticianAgent(llm_provider="gemini")
    client = agent.agent_loop.gemini_client
    print(f"Model: {client.model} | Min Aralık: {client.min_interval}s", flush=True)

    all_results = []
    stopped_early = False
    stop_reason = ""
    error_429_count = 0

    for sc_name, sc_data in scenarios.items():
        print(f"\n>>> SENARYO: {sc_name}", flush=True)
        system_state.reset_for_test()
        system_state.baseline_rps = sc_data["baseline_rps"]
        system_state.behavior = sc_data["behavior"]

        t0 = time.time()
        try:
            report = agent.analyze(traffic_summary=sc_data["traffic_summary"])
            dur = round(time.time() - t0, 2)
            res = {
                "scenario": sc_name,
                "run": 1,
                "threat_type": report.threat_type,
                "candidate_action": report.candidate_action,
                "target_ip": report.target_ip,
                "tool_count": len(report.tool_calls),
                "step_count": len(report.react_steps),
                "duration_s": dur,
                "is_fallback": getattr(report, "is_fallback", False),
                "fallback_type": getattr(report, "fallback_type", ""),
                "error": getattr(report, "error", ""),
                "thought": report.thought_process,
                "evidence": report.forensic_evidence,
                "status": "SUCCESS" if report.threat_type != "ERROR" else f"ERROR: {getattr(report, 'error', '')}"
            }
            print(f"  Sonuç: Teşhis={report.threat_type} | Eylem={report.candidate_action} | Hedef={report.target_ip or 'Yok'} | Süre={dur}s | Adım={len(report.react_steps)} | Araç={len(report.tool_calls)} | Fallback={res['is_fallback']}", flush=True)
            if report.thought_process:
                print(f"  💭 Muhakeme: {report.thought_process[:150]}", flush=True)

        except Exception as e:
            dur = round(time.time() - t0, 2)
            err_str = str(e)
            if "429" in err_str or "Quota" in err_str or "bütçe" in err_str.lower():
                error_429_count += 1
                stopped_early = True
                stop_reason = f"429 / Kota Sınırı: {err_str}"
            res = {
                "scenario": sc_name,
                "run": 1,
                "threat_type": "ERROR",
                "candidate_action": "ERROR",
                "target_ip": "",
                "tool_count": 0,
                "step_count": 0,
                "duration_s": dur,
                "thought": err_str,
                "evidence": "",
                "status": f"ERROR: {err_str}"
            }
            print(f"  HATA: {e}", flush=True)

        all_results.append(res)
        with open(output_file, "w", encoding="utf-8") as f:
            json.dump(all_results, f, ensure_ascii=False, indent=2)

        if stopped_early:
            print(f"Kota nedeniyle durduruldu: {stop_reason}", flush=True)
            break

    # Get final usage stats
    usage = client._get_usage()
    print(f"\n=== MİNİ BENCHMARK BİTTİ ===", flush=True)
    print(f"Kullanılan Model: {client.model}", flush=True)
    print(f"Bugünkü İstekler: {usage.get('requests_today', 0)} | 429 Sayısı: {usage.get('rate_limit_errors_today', 0) + error_429_count}", flush=True)

if __name__ == "__main__":
    run_mini_benchmark()
