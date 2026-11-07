import os
import sys
import json
import time
import httpx
from dotenv import load_dotenv

load_dotenv()
sys.path.insert(0, os.path.abspath("."))
os.environ["LLM_PROVIDER"] = "gemini"
os.environ["GEMINI_MODEL"] = "gemini-3.1-flash-lite"

from agents.diagnostician import DiagnosticianAgent
from agents.state import system_state
from scratch.benchmark_attacks import scenarios

agent = DiagnosticianAgent(llm_provider="gemini")
sc = scenarios["Temiz Trafik"]
system_state.reset_for_test()
system_state.baseline_rps = sc["baseline_rps"]
system_state.behavior = sc["behavior"]

# Increase timeout to 60s to see how long it takes
agent.agent_loop.gemini_client.timeout = 60.0

print("Analiz başlıyor...")
t0 = time.time()
try:
    rep = agent.analyze(traffic_summary=sc["traffic_summary"])
    dur = round(time.time() - t0, 2)
    print(f"Bitti: {dur}s | Teşhis={rep.threat_type} | Eylem={rep.candidate_action} | Adım={len(rep.react_steps)}")
    print("Düşünce:", rep.thought_process)
except Exception as e:
    print(f"Hata ({round(time.time() - t0, 2)}s):", type(e), e)
