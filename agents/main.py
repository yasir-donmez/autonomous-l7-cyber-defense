import asyncio
import time
from datetime import datetime
from contextlib import asynccontextmanager
from typing import Optional
from fastapi import FastAPI, Query
from fastapi.middleware.cors import CORSMiddleware
import uvicorn

from agents.config import WINDOW_SIZE_SECONDS
from agents.models import CycleRecord, AgentStepDetail
from agents.state import system_state
from agents.observer import ObserverAgent
from agents.diagnostician import DiagnosticianAgent
from agents.responder import ResponderAgent
from agents.executor import Executor, docker_client

observer = ObserverAgent()
diagnostician = DiagnosticianAgent()
responder = ResponderAgent()
executor = Executor()

is_running = True

async def closed_loop_worker():
    system_state.log_thought("MAPE-K", "Otonom Savunma Kapalı Döngüsü (Closed-Loop) Başlatıldı.", level="SUCCESS")
    while is_running:
        cycle_start = time.time()
        c_id = system_state.cycle_counter
        time_str = datetime.now().strftime("%H:%M:%S")

        try:
            # 1. MONITOR STEP
            t0 = time.time()
            executor.check_health()
            executor.process_quarantines()
            window_stats = observer.step()
            obs_dur = round((time.time() - t0) * 1000, 1)

            obs_thought = (
                f"Son 3 saniyelik pencerede {window_stats.total_requests} istek ({window_stats.req_per_sec:.1f} req/s) ve "
                f"{window_stats.unique_ips} tekil IP incelendi. Hata oranı %{window_stats.error_rate*100:.1f}, "
                f"yetki hatası oranı %{window_stats.auth_fail_rate*100:.1f}."
            )

            obs_detail = AgentStepDetail(
                agent="GÖZLEM",
                status="ALERT" if window_stats.auth_fail_rate > 0.25 or window_stats.req_per_sec > 25 else "NORMAL",
                duration_ms=obs_dur,
                summary=f"{window_stats.total_requests} istek ({window_stats.req_per_sec:.1f} req/s), {window_stats.unique_ips} IP",
                thought=obs_thought,
                details={
                    "total_requests": window_stats.total_requests,
                    "req_per_sec": window_stats.req_per_sec,
                    "unique_ips": window_stats.unique_ips,
                    "error_rate": window_stats.error_rate,
                    "auth_fail_rate": window_stats.auth_fail_rate,
                    "endpoints": window_stats.endpoints
                }
            )

            # 2. ANALYZE STEP (Saldırı Analisti - LLM 1)
            t1 = time.time()
            diagnosis = diagnostician.analyze(window_stats)
            diag_dur = round((time.time() - t1) * 1000, 1)

            diag_detail = AgentStepDetail(
                agent="ANALİST (LLM 1)",
                status="ALERT" if diagnosis.is_threat else "NORMAL",
                duration_ms=diag_dur,
                summary=f"{diagnosis.threat_type} (Güven: %{int(diagnosis.confidence*100)})",
                thought=diagnosis.thought_process,
                pre_tool_thought=diagnosis.pre_tool_thought,
                post_tool_thought=diagnosis.post_tool_thought,
                tool_calls=diagnosis.tool_calls,
                details={
                    "threat_type": diagnosis.threat_type,
                    "is_threat": diagnosis.is_threat,
                    "confidence": diagnosis.confidence,
                    "target_ip": diagnosis.target_ip,
                    "candidate_action": diagnosis.candidate_action,
                    "forensic_evidence": diagnosis.forensic_evidence,
                    "pre_tool_thought": diagnosis.pre_tool_thought,
                    "post_tool_thought": diagnosis.post_tool_thought,
                    "thought_process": diagnosis.thought_process
                }
            )

            # 3. PLAN & VERIFY STEP (Güvenlik Müfettişi / Critic - LLM 2)
            t2 = time.time()
            proposals, verification = responder.plan(diagnosis, window_stats)
            plan_dur = round((time.time() - t2) * 1000, 1)

            critic_status = "ALERT" if (diagnosis.is_threat and verification.verdict == "APPROVED") else ("WARN" if verification.verdict == "VETOED" else "NORMAL")
            plan_summary = f"Karar: {verification.verdict} ({verification.approved_action})" if diagnosis.is_threat else "Sistem Normal (Onaylandı)"

            plan_detail = AgentStepDetail(
                agent="MÜFETTİŞ (LLM 2)",
                status=critic_status,
                duration_ms=plan_dur,
                summary=plan_summary,
                thought=verification.verifier_thought,
                pre_tool_thought=verification.pre_tool_thought,
                post_tool_thought=verification.post_tool_thought,
                tool_calls=verification.tool_calls,
                details={
                    "verdict": verification.verdict,
                    "approved_action": verification.approved_action,
                    "service_impact": verification.service_impact,
                    "pre_tool_thought": verification.pre_tool_thought,
                    "post_tool_thought": verification.post_tool_thought,
                    "proposals": [p.model_dump() for p in proposals]
                }
            )

            # 4. EXECUTE STEP (Uygulayıcı Ajan)
            t3 = time.time()
            executor.execute_proposals(proposals)
            exec_dur = round((time.time() - t3) * 1000, 1)

            if proposals and any(p.approved_by_guardrails for p in proposals):
                targets = [p.target for p in proposals if p.approved_by_guardrails]
                exec_summary = f"Nginx kuralı uygulandı ({', '.join(targets)})"
                exec_thought = f"Nginx blocklist güncellendi ('deny {', '.join(targets)};'), Gateway reload edildi ({exec_dur} ms)."
            else:
                exec_summary = "Sistem stabil"
                exec_thought = "Tüm servisler sağlıklı, müdahale gerekmedi."

            exec_detail = AgentStepDetail(
                agent="UYGULAYICI",
                status="SUCCESS" if proposals and any(p.approved_by_guardrails for p in proposals) else "NORMAL",
                duration_ms=exec_dur,
                summary=exec_summary,
                thought=exec_thought,
                details={
                    "executed_count": len([p for p in proposals if p.approved_by_guardrails])
                }
            )

            total_dur = round((time.time() - cycle_start) * 1000, 1)

            # Construct structured Cycle Record
            cycle_record = CycleRecord(
                cycle_id=c_id,
                timestamp=cycle_start,
                formatted_time=time_str,
                total_duration_ms=total_dur,
                threat_detected=diagnosis.is_threat,
                threat_type=diagnosis.threat_type,
                observer_step=obs_detail,
                diagnostician_step=diag_detail,
                responder_step=plan_detail,
                executor_step=exec_detail
            )

            system_state.add_cycle(cycle_record)
            system_state.cycle_counter += 1

        except Exception as e:
            system_state.log_thought("MAPE-K", f"Döngü hatası: {str(e)}", level="WARN")

        await asyncio.sleep(WINDOW_SIZE_SECONDS)

@asynccontextmanager
async def lifespan(app: FastAPI):
    global is_running
    is_running = True
    loop_task = asyncio.create_task(closed_loop_worker())
    yield
    is_running = False
    loop_task.cancel()

app = FastAPI(title="Autonomous Defense Agent Service", version="1.0.0", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

@app.get("/health")
def health():
    return {"service": "defense-agent", "status": "healthy"}

@app.get("/api/dashboard/stats")
def get_stats():
    latest = system_state.window_history[-1] if system_state.window_history else None
    return {
        "latest_window": latest,
        "history": system_state.window_history[-30:]
    }

@app.get("/api/dashboard/cycles")
def get_cycles():
    return {
        "cycles": list(reversed(system_state.cycles[-15:])),
        "total_cycles_count": system_state.cycle_counter - 1
    }

@app.get("/api/dashboard/scratchpad")
def get_scratchpad():
    return {
        "entries": system_state.scratchpad[-50:]
    }

@app.get("/api/dashboard/events")
def get_events():
    return {
        "events": list(system_state.events.values()),
        "active_quarantines": system_state.active_quarantines
    }

@app.get("/api/dashboard/topology")
def get_topology():
    return {
        "services": system_state.service_health,
        "payment_backup_active": system_state.payment_backup_active,
        "active_blocks_count": len(system_state.active_quarantines)
    }

@app.post("/api/simulation/attack")
def trigger_attack(
    attack_type: str = Query("dos", regex="^(dos|bruteforce|scan|flash_crowd)$"),
    duration: int = 8,
    rps: int = 50
):
    system_state.log_thought("DEMO", f"Kullanıcı Panelinden Saldırı Başlatıldı: {attack_type.upper()}", level="ALERT")
    if docker_client:
        try:
            container = docker_client.containers.get("attacker-container")
            cmd = f"python attacks.py --type {attack_type} --url http://gateway --duration {duration} --rps {rps}"
            container.exec_run(cmd, detach=True)
            return {"status": "started", "attack_type": attack_type, "duration": duration}
        except Exception as e:
            return {"status": "error", "message": str(e)}
    return {"status": "mock_started", "attack_type": attack_type}

@app.post("/api/simulation/chaos")
def trigger_chaos(mode: str = Query("fail", regex="^(fail|latency|recover)$")):
    system_state.log_thought("DEMO", f"Kullanıcı Panelinden Arıza Simülasyonu Tetiklendi: {mode.upper()}", level="WARN")
    if docker_client:
        try:
            container = docker_client.containers.get("attacker-container")
            cmd = f"python attacks.py --type chaos_{mode} --payment-url http://payment-service:8000"
            container.exec_run(cmd, detach=True)
            return {"status": "chaos_triggered", "mode": mode}
        except Exception as e:
            return {"status": "error", "message": str(e)}
    return {"status": "mock_chaos", "mode": mode}

if __name__ == "__main__":
    uvicorn.run("agents.main:app", host="0.0.0.0", port=8000, reload=False)
