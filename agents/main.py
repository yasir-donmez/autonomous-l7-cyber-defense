"""
Ana Uygulama ve Kesintisiz Otonom Siber Savunma Servisi:

Bu modül, CyberHybridNet tabanlı otonom siber savunma sisteminin tüm bileşenlerini
her WINDOW_SIZE_SECONDS (3 sn) pencerede kesintisiz olarak çalıştırır ve FastAPI
üzerinden canlı telemetri akışını web paneline sunar.
"""
import asyncio
import time
import logging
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


async def run_pipeline_cycle(window_stats):
    """
    Tek bir 3 saniyelik savunma penceresini uçtan uca yürütür:
    Gözlem Özeti -> CyberHybridNet Teşhisi -> Guardrail Denetimi -> İcra.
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

    obs_thought = (
        f"3s Pencere Özeti: {total_reqs} istek ({avg_rps} req/s), "
        f"{uniq_ips} tekil IP, Hata Oranı: %{int(error_rate * 100)}."
    )

    obs_detail = AgentStepDetail(
        agent="GÖZLEM",
        status="ALERT" if (error_rate > 0.1 or avg_rps > 15.0) else "NORMAL",
        duration_ms=obs_dur,
        summary=f"{total_reqs} istek ({avg_rps} req/s), {uniq_ips} IP",
        thought=obs_thought,
        details={
            "traffic_summary": traffic_summary
        }
    )

    # 2. TEŞHİS ADIMI (CyberHybridNet Derin Öğrenme Çıkarımı)
    t1 = time.time()
    system_state.is_agent_busy = True
    try:
        diagnosis = await asyncio.to_thread(
            diagnostician.analyze,
            window_stats,
            traffic_summary
        )
    finally:
        system_state.is_agent_busy = False
    diag_dur = round((time.time() - t1) * 1000, 2)

    diag_status = "ALERT" if diagnosis.is_threat else ("WARN" if diagnosis.threat_type == "ERROR" else "NORMAL")
    diag_summary = (
        f"HATA: {diagnosis.error or 'Geçersiz Teşhis'}"
        if diagnosis.threat_type == "ERROR"
        else f"{diagnosis.threat_type} (Güven: %{int(diagnosis.confidence * 100)})"
    )

    diag_detail = AgentStepDetail(
        agent="DL ANALİST (CyberHybridNet)",
        status=diag_status,
        duration_ms=diag_dur,
        summary=diag_summary,
        thought=diagnosis.thought_process,
        details={
            "threat_type": diagnosis.threat_type,
            "is_threat": diagnosis.is_threat,
            "confidence": diagnosis.confidence,
            "target_ip": diagnosis.target_ip,
            "candidate_action": diagnosis.candidate_action,
            "forensic_evidence": diagnosis.forensic_evidence,
            "class_probabilities": diagnosis.class_probabilities,
            "attention_weights": diagnosis.attention_weights,
            "attention_peak_step": diagnosis.attention_peak_step,
            "key_features": diagnosis.key_features,
            "inference_latency_ms": diagnosis.inference_latency_ms
        }
    )

    # 3. DENETÇİ VE GUARDRAIL ADIMI
    t2 = time.time()
    proposals, verification = await asyncio.to_thread(
        responder.plan,
        diagnosis,
        window_stats,
        traffic_summary
    )
    plan_dur = round((time.time() - t2) * 1000, 2)

    if verification.verdict == "ERROR" or diagnosis.threat_type == "ERROR":
        critic_status = "WARN"
        plan_summary = f"Hata: {verification.error or diagnosis.error or 'Denetim Hatası'}"
    elif diagnosis.is_threat and verification.verdict == "APPROVED":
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
            "proposals": [p.model_dump() for p in proposals]
        }
    )

    # 4. UYGULAYICI ADIMI (Nginx Kural İcrası & Failover)
    t3 = time.time()
    exec_result = await asyncio.to_thread(executor.execute_proposals, proposals)
    exec_dur = round((time.time() - t3) * 1000, 2)
    enforced_at = time.time()

    blocking_proposals = [
        p for p in proposals
        if p.approved_by_guardrails and p.action_type in [
            "block_at_gateway", "rate_limit", "isolate", "restart_service", "switch_to_backup", "switch_back"
        ]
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
            exec_summary = f"Kural uygulandı ({', '.join(targets)})"
            exec_thought = f"Nginx kuralı uygulandı ('{proposals[0].action_type} {', '.join(targets)}'), Gateway reload edildi ({exec_dur} ms)."
            exec_status = "SUCCESS"
    elif verification.is_red_line_rejection:
        exec_summary = "Kırmızı Çizgi Engeli (İşlem İptal)"
        exec_thought = f"Kod Güvenlik Duvarı Eylemi Reddetti: {verification.red_line_reason}"
        exec_status = "WARN"
    elif verification.verdict == "VETOED":
        exec_summary = "Denetçi Vetosu (İşlem İptal)"
        exec_thought = f"Eylem Denetçi tarafından veto edildi ({verification.veto_reason}); sistem güvenli gözlem modunda bırakıldı."
        exec_status = "WARN"
    else:
        exec_summary = "İşlem gerekmiyor (Gözlem)"
        exec_thought = "Tüm servisler sağlıklı ve trafik olağan sınırlar dahilinde; sistem normal izleme modunda."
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
            "isolation": dict(executor.last_isolation) if any(p.action_type == "isolate" and p.approved_by_guardrails for p in proposals) else None,
        }
    )

    total_dur = round((time.time() - cycle_start) * 1000, 2)

    # 5. Canlı Telemetri ve Savunma Kaydı (CycleRecord)
    cycle_record = CycleRecord(
        cycle_id=c_id,
        timestamp=cycle_start,
        formatted_time=time_str,
        total_duration_ms=total_dur,
        threat_detected=diagnosis.is_threat,
        threat_type=diagnosis.threat_type,
        target_ip=verification.target or diagnosis.target_ip,
        candidate_action=verification.approved_action or diagnosis.candidate_action,
        class_probabilities=diagnosis.class_probabilities,
        attention_weights=diagnosis.attention_weights,
        attention_peak_step=diagnosis.attention_peak_step,
        key_features=diagnosis.key_features,
        inference_latency_ms=diagnosis.inference_latency_ms,
        guardrail_checks=verification.guardrail_checks,
        observer_step=obs_detail,
        diagnostician_step=diag_detail,
        responder_step=plan_detail,
        executor_step=exec_detail,
        red_line_triggered=verification.is_red_line_rejection,
        red_line_reason=verification.red_line_reason
    )

    system_state.add_cycle(cycle_record)
    system_state.cycle_counter += 1

    # Hafızaya karar kaydı ekle
    system_state.add_decision({
        "timestamp": cycle_start,
        "threat_type": diagnosis.threat_type,
        "target": verification.target or diagnosis.target_ip or "network",
        "action": verification.approved_action or "observe",
        "verdict": verification.verdict,
        "is_threat": diagnosis.is_threat
    })


async def continuous_defense_worker():
    """
    Her WINDOW_SIZE_SECONDS (3 sn) pencerede kesintisiz çalışan tekil savunma işçisi.
    Sakin trafikte de, saldırı anında da doğrudan ve eşit hızda akar.
    """
    logger.info("Kesintisiz Otonom Savunma İşçisi Başlatıldı (Periyot: %ds).", WINDOW_SIZE_SECONDS)
    system_state.log_thought("GÖZLEM", f"Kesintisiz Savunma Döngüsü ({WINDOW_SIZE_SECONDS}s) Başlatıldı.", level="SUCCESS")

    while is_running:
        cycle_start = time.time()
        try:
            # 1. Altyapı Sağlığı ve Süresi Dolan Karantinaların İşlenmesi
            await asyncio.to_thread(executor.check_health)
            await asyncio.to_thread(executor.process_quarantines)

            # 2. 3 Saniyelik Nginx Log Penceresini Oku ve İstatistikleri Çıkar
            window_stats = await asyncio.to_thread(observer.step)

            # 3. Kesintisiz Teşhis ve İcra Hattını Koştur
            await run_pipeline_cycle(window_stats)

        except Exception as e:
            logger.error("Savunma döngüsü istisnası: %s", str(e))
            system_state.log_thought("GÖZLEM", f"Savunma döngüsü istisnası: {str(e)}", level="WARN")

        # Bir sonraki pencereye kadar bekle
        elapsed = time.time() - cycle_start
        sleep_time = max(0.0, float(WINDOW_SIZE_SECONDS) - elapsed)
        await asyncio.sleep(sleep_time)


@asynccontextmanager
async def lifespan(app: FastAPI):
    global is_running
    is_running = True
    await asyncio.to_thread(executor.sync_quarantines_from_blocklist)

    # Tekil kesintisiz savunma işçisini başlat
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
        "history": system_state.window_history[-60:]
    }

@app.get("/api/dashboard/cycles")
def get_cycles():
    return {
        "cycles": list(reversed(system_state.cycles[-30:])),
        "total_cycles_count": max(0, system_state.cycle_counter - 1),
        "is_agent_busy": system_state.is_agent_busy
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
        "active_quarantines": system_state.active_quarantines,
        "active_rate_limits": system_state.active_rate_limits
    }

@app.get("/api/dashboard/topology")
def get_topology():
    return {
        "services": system_state.service_health,
        "payment_backup_active": system_state.payment_backup_active,
        "active_blocks_count": len(system_state.active_quarantines),
        "red_line_rejections": system_state.red_line_rejections[-10:]
    }

@app.post("/api/simulation/attack")
def trigger_attack(
    attack_type: str = Query("dos", pattern="^(dos|bruteforce|scan|flash_crowd|malware)$"),
    duration: int = 8,
    rps: int = 50
):
    system_state.log_thought("DEMO", f"Kullanıcı Panelinden Saldırı Simülasyonu Tetiklendi: {attack_type.upper()}", level="WARN")
    scenario_map = {
        "dos": "simulation/v2/scenarios/dos_pulsating.yaml",
        "bruteforce": "simulation/v2/scenarios/bruteforce_sqli.yaml",
        "scan": "simulation/v2/scenarios/scanning_owasp.yaml",
        "flash_crowd": "simulation/v2/scenarios/flash_crowd.yaml",
        "malware": "simulation/v2/scenarios/malware_c2_exfil.yaml"
    }
    target_scenario = scenario_map.get(attack_type, "simulation/v2/scenarios/dos_pulsating.yaml")

    if docker_client:
        try:
            container = docker_client.containers.get("cyber-simulation-v2")
            cmd = f"python /workspace/simulation/v2/scenario_runner.py --scenario {target_scenario} --target http://nginx-gateway:80 --duration {duration} --concurrent-normal"
            container.exec_run(cmd, detach=True)
            return {"status": "success", "message": f"{attack_type} saldırısı simulation/v2 üzerinden başlatıldı."}
        except Exception as e:
            return {"status": "error", "message": f"Saldırı tetikleme hatası: {str(e)}"}
    else:
        return {"status": "simulated", "message": "Docker istemcisi bulunamadı; saldırı simüle edildi."}

@app.post("/api/simulation/chaos")
def trigger_chaos(mode: str = Query("fail", pattern="^(fail|latency|recover)$")):
    system_state.log_thought("DEMO", f"Kullanıcı Panelinden Arıza Simülasyonu Tetiklendi: {mode.upper()}", level="WARN")
    from agents.config import SERVICE_HEALTH_TARGETS
    target_payment_url = SERVICE_HEALTH_TARGETS.get("payment-service", "http://payment-service:8000/health").replace("/health", "")
    try:
        import httpx
        with httpx.Client(timeout=3.0) as client:
            if mode == "fail":
                client.post(f"{target_payment_url}/chaos/fail?enable=true")
            elif mode == "latency":
                client.post(f"{target_payment_url}/chaos/latency?seconds=5.0")
            elif mode == "recover":
                client.post(f"{target_payment_url}/chaos/fail?enable=false")
                client.post(f"{target_payment_url}/chaos/latency?seconds=0.0")
        return {"status": "success", "message": f"Kaos ({mode}) doğrudan uygulandı."}
    except Exception as e:
        return {"status": "error", "message": f"Kaos tetikleme hatası: {str(e)}"}

@app.post("/api/simulation/reset")
@app.post("/api/dashboard/reset")
async def reset_simulation_state():
    """
    Test koşuları arasında tam sıfırlama: gözlemci, pencereler, olaylar,
    karantinalar ve durum temizlenir.
    """
    system_state.reset()
    observer.reset()
    executor.clear_all_blocks()
    system_state.log_thought("SİSTEM", "Sistem durumu ve karantinalar tamamen sıfırlandı.", level="INFO")
    return {"status": "success", "message": "Sistem durumu sıfırlandı."}
