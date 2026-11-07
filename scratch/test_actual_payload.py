import os
import sys
import json
import time
import httpx
from dotenv import load_dotenv

load_dotenv()
sys.path.insert(0, os.path.abspath("."))
os.environ["LLM_PROVIDER"] = "gemini"

from agents.diagnostician import DiagnosticianAgent
from agents.state import system_state
from scratch.benchmark_attacks import scenarios

agent = DiagnosticianAgent(llm_provider="gemini")
client = agent.agent_loop.gemini_client

# Let's see what payload is generated for step 1 of Temiz Trafik
sc = scenarios["Temiz Trafik"]
system_state.reset_for_test()
system_state.baseline_rps = sc["baseline_rps"]
system_state.behavior = sc["behavior"]

from agents.behavior import format_telemetry_table
table = format_telemetry_table(sc["behavior"]["snapshot"], total_rps=1.8, baseline_rps=2.0)
case_prompt = f"Gözlem Özeti: 53 istek, 1.8 RPS, 4 IP\n\n{table}\n\nTrafiği değerlendir ve en uygun teşhisi seç."

system_content = agent.agent_loop.system_prompt + "\n\n[KULLANABİLECEĞİN ARAÇLAR]\n" + agent.agent_loop.tool_catalog
messages = [
    {"role": "system", "content": system_content},
    {"role": "user", "content": case_prompt}
]

system_inst, contents = client._prepare_contents(messages)
adapted_schema = client._adapt_schema(agent.agent_loop.react_schema)

print(f"Model: {client.model}")
print(f"System instruction len: {len(system_inst['parts'][0]['text'])}")
print(f"Contents len: {len(contents)}")
print(f"Adapted schema: {json.dumps(adapted_schema, ensure_ascii=False)}")

gen_config = {
    "responseMimeType": "application/json",
    "temperature": 0.1,
    "thinkingConfig": {"thinkingBudget": 0},
    "responseSchema": adapted_schema
}
payload = {
    "contents": contents,
    "generationConfig": gen_config,
    "systemInstruction": system_inst
}

candidates = ["gemini-3-flash-preview", "gemini-flash-lite-latest", "gemini-3.1-flash-lite-preview", "gemini-3.1-flash-lite"]

for cand_model in candidates:
    print(f"\n--- Model deneniyor: {cand_model} ---")
    url = f"https://generativelanguage.googleapis.com/v1beta/models/{cand_model}:generateContent?key={client.api_key}"
    t0 = time.time()
    try:
        with httpx.Client(timeout=30.0) as http_client:
            r = http_client.post(url, json=payload)
        dur = round(time.time() - t0, 2)
        print(f"Status: {r.status_code} ({dur}s)")
        if r.status_code == 200:
            print("BAŞARILI! Yanıt:", r.text[:200])
            break
        else:
            print("Hata:", r.text[:150])
    except Exception as e:
        print(f"Hata ({round(time.time() - t0, 2)}s): {type(e).__name__}: {e}")
