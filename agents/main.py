"""
agents.main
~~~~~~~~~~~
Kesintisiz Otonom Siber Savunma Servisi (FastAPI + CyberHybridNet):
  - Her WINDOW_SIZE_SECONDS (3 sn) pencerede gözlem, toplu (batch) derin öğrenme teşhisi,
    guardrail denetimi ve Nginx/Docker icrasını yürütür.
  - Saldırı anında baseline poisoning korumasını (system_state.is_alarm_active) aktif eder.
"""
import asyncio
import json
import time
import logging
from pathlib import Path
from datetime import datetime
from contextlib import asynccontextmanager
from fastapi import FastAPI, Query
from fastapi.middleware.cors import CORSMiddleware

from agents.config import WINDOW_SIZE_SECONDS
from agents.models import CycleRecord, AgentStepDetail
from agents.state import system_state
from agents.observer import ObserverAgent
from agents.diagnostician import DiagnosticianAgent
from agents.responder import ResponderAgent
from agents.executor import Executor, docker_client

logger = logging.getLogger("main")

observer = ObserverAgent()
diagnostician = DiagnosticianAgent()
responder = ResponderAgent()
executor = Executor()

is_running = True

SCENARIO_MAP = {
    "dos": "simulation/scenarios/dos_http_flood_single.yaml",
    "ddos": "simulation/scenarios/ddos_http_flood_k6.yaml",
    "slowloris": "simulation/scenarios/dos_slowloris_slowhttptest.yaml",
    "slowloris_python": "simulation/scenarios/dos_slowloris_python.yaml",
    "bruteforce": "simulation/scenarios/bruteforce_credential_stuffing.yaml",
    "hydra": "simulation/scenarios/bruteforce_dictionary_hydra.yaml",
    "spray": "simulation/scenarios/bruteforce_password_spray.yaml",
    "scan": "simulation/scenarios/scan_owasp_probes.yaml",
    "ffuf": "simulation/scenarios/scan_directory_ffuf.yaml",
    "sqlmap": "simulation/scenarios/scan_sqli_sqlmap.yaml",
    "c2": "simulation/scenarios/c2_beaconing_exfil.yaml",
    "malware": "simulation/scenarios/c2_beaconing_exfil.yaml",
    "c2_stealth": "simulation/scenarios/c2_stealth_exfil.yaml",
    "flash_crowd": "simulation/scenarios/flash_crowd_campaign.yaml",
}


async def run_pipeline_cycle(window_stats) -> None:
    """
    Tek bir 3 saniyelik savunma penceresini uçtan uca yürütür:
    Gözlem Özeti -> Toplu CyberHybridNet Teşhisi -> Guardrail Denetimi -> İcra.
    """
    cycle_start = time.time()
    c_id = system_state.cycle_counter
    time_str = datetime.now().strftime("%H:%M:%S")

    # 1. GÖZLEM ADIMI
    t0 = time.time()
    traffic_summary = system_state.get_traffic_summary()
    obs_dur = round((time.time() - t0) * 1000, 2)

    total_reqs = traffic_summary.get("total_requests", 0)
    avg_rps = traffic_summary.get("avg_rps", 0.0)
    uniq_ips = traffic_summary.get("unique_ips_count", 0)
    error_rate = traffic_summary.get("avg_error_rate", 0.0)

    obs_detail = AgentStepDetail(
        agent="GÖZLEM",
        status="ALERT" if (error_rate > 0.1 or avg_rps > 15.0) else "NORMAL",
        duration_ms=obs_dur,
        summary=f"{total_reqs} istek ({avg_rps} req/s), {uniq_ips} IP",
        thought=f"3s Pencere Özeti: {total_reqs} istek ({avg_rps} req/s), {uniq_ips} tekil IP, Hata: %{int(error_rate * 100)}.",
        details={"traffic_summary": traffic_summary},
    )

    # 2. TOPLU TEŞHİS ADIMI (CyberHybridNet Batch Inference)
    t1 = time.time()
    system_state.is_agent_busy = True
    try:
        diagnoses = await asyncio.to_thread(
            diagnostician.analyze_window,
            window_stats,
            traffic_summary,
        )
    finally:
        system_state.is_agent_busy = False
    diag_dur = round((time.time() - t1) * 1000, 2)

    primary = diagnoses[0]
    system_state.is_alarm_active = any(d.is_threat for d in diagnoses)

    diag_status = "ALERT" if primary.is_threat else ("WARN" if primary.threat_type == "ERROR" else "NORMAL")
    extra_threats = max(0, len(diagnoses) - 1)
    diag_summary = (
        f"HATA: {primary.error or 'Geçersiz Teşhis'}"
        if primary.threat_type == "ERROR"
        else f"{primary.threat_type} (%{int(primary.confidence * 100)})"
        + (f" +{extra_threats} ek tehdit" if extra_threats > 0 else "")
    )

    diag_detail = AgentStepDetail(
        agent="DL ANALİST (CyberHybridNet)",
        status=diag_status,
        duration_ms=diag_dur,
        summary=diag_summary,
        thought=primary.thought_process,
        details={
            "threat_type": primary.threat_type,
            "is_threat": primary.is_threat,
            "confidence": primary.confidence,
            "target_ip": primary.target_ip,
            "candidate_action": primary.candidate_action,
            "forensic_evidence": primary.forensic_evidence,
            "class_probabilities": primary.class_probabilities,
            "attention_weights": primary.attention_weights,
            "attention_peak_step": primary.attention_peak_step,
            "key_features": primary.key_features,
            "inference_latency_ms": primary.inference_latency_ms,
            "detected_threats_count": len([d for d in diagnoses if d.is_threat]),
            "detected_targets": [d.target_ip for d in diagnoses if d.is_threat and d.target_ip],
        },
    )

    # 3. DENETÇİ VE GUARDRAIL ADIMI
    t2 = time.time()
    proposals, verifications = await asyncio.to_thread(
        responder.plan_batch,
        diagnoses,
        window_stats,
        traffic_summary,
    )
    plan_dur = round((time.time() - t2) * 1000, 2)
    verification = verifications[0]

    if verification.verdict == "ERROR" or primary.threat_type == "ERROR":
        critic_status = "WARN"
        plan_summary = f"Hata: {verification.error or primary.error or 'Denetim Hatası'}"
    elif primary.is_threat and verification.verdict in {"APPROVED", "DOWNGRADED"}:
        critic_status = "ALERT"
        plan_summary = f"Karar: {verification.verdict} ({verification.approved_action})"
    elif verification.verdict == "VETOED":
        critic_status = "WARN"
        plan_summary = f"Karar: {verification.verdict} ({verification.approved_action})"
    else:
        critic_status = "NORMAL"
        plan_summary = "Sistem Normal (Onaylandı)"

    plan_detail = AgentStepDetail(
        agent="GÜVENLİK DENETÇİSİ (Guardrail)",
        status=critic_status,
        duration_ms=plan_dur,
        summary=plan_summary,
        thought=verification.verifier_thought,
        is_red_line_rejection=verification.is_red_line_rejection,
        red_line_reason=verification.red_line_reason,
        details={
            "verdict": verification.verdict,
            "approved_action": verification.approved_action,
            "service_impact": verification.service_impact,
            "veto_reason": verification.veto_reason,
            "guardrail_checks": verification.guardrail_checks,
            "proposals": [p.model_dump() for p in proposals],
        },
    )

    # 4. UYGULAYICI ADIMI
    t3 = time.time()
    exec_result = await asyncio.to_thread(executor.execute_proposals, proposals)
    exec_dur = round((time.time() - t3) * 1000, 2)
    enforced_at = time.time()

    blocking_proposals = [
        p for p in proposals
        if p.approved_by_guardrails
        and p.action_type in {"block_at_gateway", "rate_limit", "isolate", "restart_service"}
    ]

    if blocking_proposals:
        targets = [p.target for p in blocking_proposals]
        has_error = exec_result and (not exec_result.get("success", True) or len(exec_result.get("errors", [])) > 0)
        if has_error:
            errors_str = "; ".join(exec_result.get("errors", []))
            exec_summary = f"Nginx kuralı uygulanamadı ({', '.join(targets)})"
            exec_thought = f"Uygulama hatası: {errors_str}"
            exec_status = "WARN"
        else:
            exec_summary = f"Kural uygulandı ({', '.join(targets[:3])})"
            exec_thought = (
                f"Nginx/Docker kuralı uygulandı ({len(blocking_proposals)} hedef: {', '.join(targets[:5])}), "
                f"Gateway reload edildi ({exec_dur} ms)."
            )
            exec_status = "SUCCESS"
    elif verification.is_red_line_rejection:
        exec_summary = "Kırmızı Çizgi Engeli (İşlem İptal)"
        exec_thought = f"Kod Güvenlik Duvarı Eylemi Reddetti: {verification.red_line_reason}"
        exec_status = "WARN"
    elif verification.verdict == "VETOED":
        exec_summary = "Denetçi Vetosu (İşlem İptal)"
        exec_thought = f"Eylem Denetçi tarafından veto edildi ({verification.veto_reason}); sistem güvenli gözlem modunda."
        exec_status = "WARN"
    else:
        exec_summary = "İşlem gerekmiyor (Gözlem)"
        exec_thought = "Tüm servisler sağlıklı ve trafik olağan sınırlar dahilinde; sistem izleme modunda."
        exec_status = "NORMAL"

    exec_detail = AgentStepDetail(
        agent="UYGULAYICI",
        status=exec_status,
        duration_ms=exec_dur,
        summary=exec_summary,
        thought=exec_thought,
        details={
            "executed_count": exec_result.get("executed_count", 0) if exec_result else 0,
            "errors": exec_result.get("errors", []) if exec_result else [],
            "enforced_at": enforced_at,
            "actions": [{"type": p.action_type, "target": p.target, "approved": p.approved_by_guardrails} for p in proposals],
            "isolation": dict(executor.last_isolation)
            if any(p.action_type == "isolate" and p.approved_by_guardrails for p in proposals)
            else None,
        },
    )

    total_dur = round((time.time() - cycle_start) * 1000, 2)

    cycle_record = CycleRecord(
        cycle_id=c_id,
        timestamp=cycle_start,
        formatted_time=time_str,
        total_duration_ms=total_dur,
        threat_detected=primary.is_threat,
        threat_type=primary.threat_type,
        target_ip=verification.target or primary.target_ip,
        candidate_action=verification.approved_action or primary.candidate_action,
        class_probabilities=primary.class_probabilities,
        attention_weights=primary.attention_weights,
        attention_peak_step=primary.attention_peak_step,
        key_features=primary.key_features,
        inference_latency_ms=primary.inference_latency_ms,
        guardrail_checks=verification.guardrail_checks,
        observer_step=obs_detail,
        diagnostician_step=diag_detail,
        responder_step=plan_detail,
        executor_step=exec_detail,
        red_line_triggered=verification.is_red_line_rejection,
        red_line_reason=verification.red_line_reason,
    )

    system_state.add_cycle(cycle_record)
    system_state.cycle_counter += 1

    for d, v in zip(diagnoses, verifications):
        system_state.add_decision({
            "timestamp": cycle_start,
            "threat_type": d.threat_type,
            "target": v.target or d.target_ip or "network",
            "action": v.approved_action or "observe",
            "verdict": v.verdict,
            "is_threat": d.is_threat,
        })


async def continuous_defense_worker() -> None:
    logger.info("Kesintisiz Otonom Savunma İşçisi Başlatıldı (Periyot: %ds).", WINDOW_SIZE_SECONDS)
    system_state.log_thought("GÖZLEM", f"Kesintisiz Savunma Döngüsü ({WINDOW_SIZE_SECONDS}s) Başlatıldı.", level="SUCCESS")

    while is_running:
        cycle_start = time.time()
        try:
            await asyncio.to_thread(executor.check_health)
            await asyncio.to_thread(executor.process_quarantines)
            window_stats = await asyncio.to_thread(observer.step)
            await run_pipeline_cycle(window_stats)
        except Exception as e:
            logger.error("Savunma döngüsü istisnası: %s", str(e))
            system_state.log_thought("GÖZLEM", f"Savunma döngüsü istisnası: {str(e)}", level="WARN")

        elapsed = time.time() - cycle_start
        await asyncio.sleep(max(0.0, float(WINDOW_SIZE_SECONDS) - elapsed))


@asynccontextmanager
async def lifespan(app: FastAPI):
    global is_running
    is_running = True
    await asyncio.to_thread(executor.sync_quarantines_from_blocklist)
    defense_task = asyncio.create_task(continuous_defense_worker())
    yield
    is_running = False
    defense_task.cancel()


app = FastAPI(title="Autonomous Defense Agent Service", version="2.0.0", lifespan=lifespan)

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
        "history": system_state.window_history[-60:],
    }


@app.get("/api/dashboard/cycles")
def get_cycles():
    return {
        "cycles": list(reversed(system_state.cycles[-30:])),
        "total_cycles_count": max(0, system_state.cycle_counter - 1),
        "is_agent_busy": system_state.is_agent_busy,
    }


@app.get("/api/dashboard/scratchpad")
def get_scratchpad():
    return {"entries": system_state.scratchpad[-50:]}


@app.get("/api/dashboard/events")
def get_events():
    return {
        "events": list(system_state.events.values()),
        "active_quarantines": system_state.active_quarantines,
        "active_rate_limits": system_state.active_rate_limits,
    }


@app.get("/api/dashboard/topology")
def get_topology():
    return {
        "services": system_state.service_health,
        "active_blocks_count": len(system_state.active_quarantines),
        "red_line_rejections": system_state.red_line_rejections[-10:],
    }


@app.get("/api/dashboard/model-report")
def get_model_report():
    report_path = Path(__file__).resolve().parent / "ml" / "weights" / "training_report.json"
    if not report_path.exists():
        return {"available": False, "report": None}
    try:
        with open(report_path, "r", encoding="utf-8") as f:
            return {"available": True, "report": json.load(f)}
    except Exception as e:
        return {"available": False, "report": None, "error": str(e)}


@app.post("/api/simulation/attack")
def trigger_attack(
    attack_type: str = Query(
        "dos",
        pattern="^(dos|ddos|slowloris|slowloris_python|bruteforce|hydra|spray|scan|ffuf|sqlmap|c2|c2_stealth|malware|flash_crowd)$",
    ),
    duration: int = 8,
):
    system_state.log_thought("DEMO", f"Kullanıcı Panelinden Saldırı Simülasyonu Tetiklendi: {attack_type.upper()}", level="WARN")
    target_scenario = SCENARIO_MAP.get(attack_type, SCENARIO_MAP["dos"])

    if docker_client:
        try:
            container = docker_client.containers.get("cyber-simulation")
            cmd = (
                f"python /workspace/simulation/scenario_runner.py "
                f"--scenario {target_scenario} --target http://nginx-gateway:80 --duration {duration} --concurrent-normal"
            )
            container.exec_run(cmd, detach=True)
            return {"status": "success", "message": f"{attack_type} saldırısı ({target_scenario}) başlatıldı."}
        except Exception as e:
            return {"status": "error", "message": f"Saldırı tetikleme hatası: {str(e)}"}
    return {"status": "simulated", "message": "Docker istemcisi bulunamadı; saldırı simüle edildi."}


@app.post("/api/simulation/reset")
@app.post("/api/dashboard/reset")
async def reset_simulation_state():
    system_state.reset()
    observer.reset()
    executor.clear_all_blocks()
    system_state.log_thought("SİSTEM", "Sistem durumu ve karantinalar tamamen sıfırlandı.", level="INFO")
    return {"status": "success", "message": "Sistem durumu sıfırlandı."}
