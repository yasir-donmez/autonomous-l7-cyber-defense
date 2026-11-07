import os
import sys
import json
import httpx
from dotenv import load_dotenv

load_dotenv()
api_key = os.getenv("GEMINI_API_KEY", "")

url = f"https://generativelanguage.googleapis.com/v1beta/models/gemini-3.1-flash-lite:generateContent?key={api_key}"

system_instruction = {
    "parts": [{"text": "Sen otonom siber savunma analistisin. ReAct formatında adım adım düşün ve JSON şemasına uy."}]
}

schema = {
    "type": "object",
    "properties": {
        "thought": {"type": "string"},
        "action": {"type": "string", "enum": ["inspect_ip_payloads", "final_decision"]},
        "action_input": {"type": "object"}
    },
    "required": ["thought", "action", "action_input"]
}

contents = [
    {
        "role": "user",
        "parts": [{"text": "Telemetri: 198.51.100.124 IP'sinden 25 istek geldi. İlk adımını belirle."}]
    },
    {
        "role": "model",
        "parts": [{"text": json.dumps({"thought": "İstemcinin payloadlarını inceleyelim.", "action": "inspect_ip_payloads", "action_input": {"ip": "198.51.100.124"}})}]
    },
    {
        "role": "user",
        "parts": [{"text": "Gözlem (inspect_ip_payloads çıktısı):\nİstekler 200 OK, GET /orders, normal tarayıcı User-Agent.\nŞimdi nihai kararını ver."}]
    }
]

payload = {
    "systemInstruction": system_instruction,
    "contents": contents,
    "generationConfig": {
        "responseMimeType": "application/json",
        "responseSchema": schema,
        "temperature": 0.1,
        "thinkingConfig": {"thinkingBudget": 0}
    }
}

with httpx.Client(timeout=15.0) as client:
    resp = client.post(url, json=payload)
    print("Status:", resp.status_code)
    if resp.status_code == 200:
        cand = resp.json()["candidates"][0]["content"]["parts"][0]["text"]
        print("Yanıt:", cand)
    else:
        print("Hata:", resp.text)
