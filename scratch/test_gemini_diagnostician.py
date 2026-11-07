import os
import sys
import json
import time

sys.stdout.reconfigure(encoding='utf-8', errors='replace')
sys.path.insert(0, os.path.abspath("."))
os.environ["LLM_PROVIDER"] = "gemini"
os.environ["GEMINI_MODEL"] = "gemini-3.1-flash-lite"

from agents.diagnostician import DiagnosticianAgent
from agents.state import system_state
from scratch.benchmark_attacks import scenarios

agent = DiagnosticianAgent(llm_provider="gemini")
print(f"Agent provider: {agent.agent_loop.llm_provider}, model: {agent.agent_loop.gemini_client.model}")

# Test 1: Temiz Trafik
sc = scenarios["Temiz Trafik"]
system_state.reset_for_test()
system_state.baseline_rps = sc["baseline_rps"]
system_state.behavior = sc["behavior"]

t0 = time.time()
rep = agent.analyze(traffic_summary=sc["traffic_summary"])
dur = round(time.time() - t0, 2)
print(f"\n[Temiz Trafik] Teşhis={rep.threat_type} | Eylem={rep.candidate_action} | Süre={dur}s | Adım={len(rep.react_steps)} | Araç={len(rep.tool_calls)}")
print(f"  Düşünce: {rep.thought_process}")

# Test 2: DoS
sc_dos = scenarios["DoS"]
system_state.reset_for_test()
system_state.baseline_rps = sc_dos["baseline_rps"]
system_state.behavior = sc_dos["behavior"]

t0 = time.time()
rep_dos = agent.analyze(traffic_summary=sc_dos["traffic_summary"])
dur_dos = round(time.time() - t0, 2)
print(f"\n[DoS] Teşhis={rep_dos.threat_type} | Eylem={rep_dos.candidate_action} | Hedef={rep_dos.target_ip} | Süre={dur_dos}s | Adım={len(rep_dos.react_steps)} | Araç={len(rep_dos.tool_calls)}")
print(f"  Düşünce: {rep_dos.thought_process}")
