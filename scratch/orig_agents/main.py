import asyncio
import time
import logging
from datetime import datetime
from contextlib import asynccontextmanager
from typing import Set
from fastapi import FastAPI, Query
from fastapi.middleware.cors import CORSMiddleware
import uvicorn

from agents.config import WINDOW_SIZE_SECONDS, ROUTINE_INTERVAL_SECONDS, ALLOWLIST, SENSITIVE_ENDPOINTS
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

# --- Async Coordination & Locks ---
agent_event_queue: asyncio.Queue = asyncio.Queue()
gpu_lock = asyncio.Lock()  # Tek anda tek LLM çağrısı; Analist ve Müfettiş SIRALI, GPU çakışması YOK
active_investigating_ips: Set[str] = set()  # Aynı IP için paralel ikinci döngü açılmaz


class AgentEventHint:
    """
    Gözlem tetikleri veya rutin zamanlayıcıdan gelen uyandırma ipucu.
    Karar vermez; yalnızca ajan döngüsünü tetikler.
    """
    def __init__(self, source: str, reason: str, timestamp: float, candidate_ip: str = ""):
        self.source = source  # "trigger" | "routine"
        self.reason = reason
        self.timestamp = timestamp
        self.candidate_ip = candidate_ip


async def observation_worker():
    """
    Bağımsız Gözlem Döngüsü (3 saniye):
    Nginx loglarını okur, pencereleri halka tampona yazar ve metrikleri hesaplar.
    Ajanları HİÇ beklemez; dashboard grafikleri kesintisiz buradan beslenir.
    Anomali eşiği aşılırsa olay kuyruğuna ipucu bırakır.
    """
    system_state.log_thought("GÖZLEM", "Bağımsız Gözlem Döngüsü (3s) Başlatıldı.", level="SUCCESS")
    while is_running:
        try:
            # 1. Altyapı ve Karantina Süreçleri
            await asyncio.to_thread(executor.check_health)
            await asyncio.to_thread(executor.process_quarantines)

            # 2. 3 saniyelik Nginx penceresini işle
            window_stats = await asyncio.to_thread(observer.step)

            # 3. Basit Anomali Tetikleri (Yalnızca 'ipucu', asla karar vermez)
            tot = max(window_stats.total_requests, 1)
            single_ratio = window_stats.max_req_per_ip / tot

            # Per-IP threat indicators (unaffected by legitimate background volume)
            scan_stat = next(
                (s for s in window_stats.top_ips if s.ip not in ALLOWLIST and s.unique_endpoints_count >= 4 and s.error_count >= 4),
                None
            )
            brute_stat = next(
                (s for s in window_stats.top_ips if s.ip not in ALLOWLIST and s.auth_fail_count >= 4),
                None
            )
            high_auth_fails = bool(brute_stat) or (window_stats.auth_fail_rate >= 0.25 and window_stats.total_requests >= 5)
            extreme_single = (window_stats.req_per_sec >= 15 and single_ratio >= 0.50)
            scanning = bool(scan_stat) or (window_stats.unique_endpoints >= 4 and window_stats.error_rate >= 0.25)
            service_degraded = any(not h for h in system_state.service_health.values())
            high_traffic_jump = (window_stats.req_per_sec >= 20)

            # Dynamic Exfiltration Threshold (5x dynamic baseline or sensitive endpoint access)
            dyn_exfil_thresh = max(getattr(system_state, "baseline_payload_bytes", 1500.0) * 5.0, 20000.0)
            has_sensitive_in_window = any(sep in window_stats.endpoints for sep in SENSITIVE_ENDPOINTS)

            # Malware behavior indicators (Beaconing & Data Exfiltration)
            malware_stat = next(
                (s for s in window_stats.top_ips if (getattr(s, "is_periodic", False) and getattr(s, "beaconing_score", 0.0) >= 0.70) or getattr(s, "avg_bytes", 0.0) >= dyn_exfil_thresh or (has_sensitive_in_window and getattr(s, "avg_bytes", 0.0) >= 8000.0)),
                None
            )
            has_beaconing = bool(malware_stat and getattr(malware_stat, "is_periodic", False))
            has_exfiltration = bool(malware_stat and (getattr(malware_stat, "avg_bytes", 0.0) >= dyn_exfil_thresh or (has_sensitive_in_window and getattr(malware_stat, "avg_bytes", 0.0) >= 8000.0)))

            if malware_stat:
                candidate = malware_stat.ip
            elif brute_stat:
                candidate = brute_stat.ip
            elif scan_stat:
                candidate = scan_stat.ip
            elif window_stats.top_ips:
                candidate = window_stats.top_ips[0].ip
            else:
                candidate = ""

            is_candidate_protected = (candidate in ALLOWLIST or candidate in ["locust", "locust-traffic", "gateway", "nginx-gateway"])
            if is_candidate_protected:
                extreme_single = False
                has_beaconing = False
                has_exfiltration = False

            if high_auth_fails or extreme_single or scanning or service_degraded or high_traffic_jump or has_beaconing or has_exfiltration:
                reason_parts = []
                if high_auth_fails:
                    reason_parts.append(f"Yetki Hatası Sıçraması (%{int(window_stats.auth_fail_rate * 100)})")
                if extreme_single:
                    reason_parts.append(f"Tek IP Baskınlığı ({candidate}, %{int(single_ratio * 100)})")
                if scanning:
                    reason_parts.append(f"Dizin Tarama İpucu ({window_stats.unique_endpoints} endpoint)")
                if service_degraded:
                    reason_parts.append("Mikroservis Sağlık Bozulması")
                if high_traffic_jump:
                    reason_parts.append(f"Yüksek Trafik Sıçraması ({window_stats.req_per_sec:.1f} req/s)")
                if has_beaconing:
                    reason_parts.append(f"C2 Beaconing Sinyali İpucu ({candidate})")
                if has_exfiltration:
                    reason_parts.append(f"Yüksek Hacimli Veri Çekimi İpucu ({candidate})")

                hint = AgentEventHint(
                    source="trigger",
                    reason="; ".join(reason_parts),
                    timestamp=time.time(),
                    candidate_ip=candidate
                )
                await agent_event_queue.put(hint)

        except Exception as e:
            logger.warning("Gözlem döngüsü istisnası: %s", str(e))

        await asyncio.sleep(WINDOW_SIZE_SECONDS)


async def routine_timer_worker():
    """
    Rutin Zamanlayıcı (Env: ROUTINE_INTERVAL_SECONDS, varsayılan 30s):
    Normal trafikte de ajanların çalışması, karar vermesi ve kartta görünmesi için
    periyodik uyandırma ipucu üretir.
    """
    system_state.log_thought("ZAMANLAYICI", f"Rutin Ajan Zamanlayıcısı ({ROUTINE_INTERVAL_SECONDS}s) Başlatıldı.", level="INFO")
    while is_running:
        await asyncio.sleep(ROUTINE_INTERVAL_SECONDS)
        hint = AgentEventHint(
            source="routine",
            reason=f"{ROUTINE_INTERVAL_SECONDS}s Rutin Güvenlik Taraması",
            timestamp=time.time()
        )
        await agent_event_queue.put(hint)


async def agent_worker_loop():
    """
    Ajan Yürütücü Döngüsü (ReAct Multi-Agent):
    Olay kuyruğunu dinler.
    Kuyruk Kuralları:
      - Ajan meşgulken gelen olaylar birleştirilir (yığılmaz).
      - Bitince EN GÜNCEL veriye bakar.
      - Aynı IP için paralel ikinci döngü açılmaz.
      - GPU için tek anda tek LLM çağrısı; Analist ve Müfettiş SIRALI.
    """
    system_state.log_thought("AJANLAR", "Ajan Yürütücü ReAct Döngüsü Başlatıldı.", level="SUCCESS")
    while is_running:
        hint = await agent_event_queue.get()

        # 1. Kuyruk Birleştirme (Coalescing): Meşgulken biriken olayları topla
        drained_events = [hint]
        while not agent_event_queue.empty():
            try:
                extra = agent_event_queue.get_nowait()
                drained_events.append(extra)
            except asyncio.QueueEmpty:
                break

        # Tetik olayları rutin olaylara önceliklidir
        chosen_hint = next((e for e in drained_events if e.source == "trigger"), drained_events[-1])
        candidate_ip = chosen_hint.candidate_ip

        # Aynı IP için paralel ikinci döngü açılmaz
        if candidate_ip and candidate_ip in active_investigating_ips:
            continue

        if candidate_ip:
            active_investigating_ips.add(candidate_ip)

        system_state.is_agent_busy = True
        try:
            async with gpu_lock:
                await run_agent_cycle(chosen_hint)
        except Exception as e:
            system_state.log_thought("MAPE-K", f"Ajan döngüsü kritik hatası: {str(e)}", level="WARN")
        finally:
            system_state.is_agent_busy = False
            if candidate_ip:
                active_investigating_ips.discard(candidate_ip)


async def run_agent_cycle(hint: AgentEventHint):
    """
    Tek bir ReAct Karar Döngüsünü Uçtan Uca Yürütür:
    Gözlem Özeti -> Analist (LLM 1) -> Müfettiş (LLM 2) -> (Gerekirse Tur 2 Revizyon) -> Uygulayıcı (Kod).
    """
    cycle_start = time.time()
    c_id = system_state.cycle_counter
    time_str = datetime.now().strftime("%H:%M:%S")

    # 1. GÖZLEM ÖZETİ (Ajana ham pencereler değil, 'son karardan bu yana' özet sunulur)
    t0 = time.time()
    traffic_summary = system_state.get_traffic_summary()
    latest_window = system_state.window_history[-1] if system_state.window_history else None
    obs_dur = round((time.time() - t0) * 1000, 1)

    obs_thought = (
        f"Gözlem Özeti [{hint.reason}]: {traffic_summary.get('window_count', 0)} pencere, "
        f"{traffic_summary.get('total_requests', 0)} istek, Ort. RPS: {traffic_summary.get('avg_rps', 0.0)}, "
        f"Tekil IP: {traffic_summary.get('unique_ips_count', 0)}, Hata: %{int(traffic_summary.get('avg_error_rate', 0.0)*100)}."
    )

    obs_detail = AgentStepDetail(
        agent="GÖZLEM",
        status="ALERT" if hint.source == "trigger" else "NORMAL",
        duration_ms=obs_dur,
        summary=f"{traffic_summary.get('total_requests', 0)} istek ({traffic_summary.get('avg_rps', 0.0)} req/s), {traffic_summary.get('unique_ips_count', 0)} IP",
        thought=obs_thought,
        details={
            "source": hint.source,
            "reason": hint.reason,
            "traffic_summary": traffic_summary
        }
    )

    # 2. ANALİST ADIMI (LLM 1 - JSON ReAct)
    t1 = time.time()
    diagnosis = await asyncio.to_thread(
        diagnostician.analyze,
        latest_window,
        traffic_summary
    )
    diag_dur = round((time.time() - t1) * 1000, 1)

    diag_detail = AgentStepDetail(
        agent="ANALİST (LLM 1)",
        status="ALERT" if diagnosis.is_threat else "NORMAL",
        duration_ms=diag_dur,
        summary=f"{diagnosis.threat_type} (Güven: %{int(diagnosis.confidence * 100)})",
        thought=diagnosis.thought_process,
        pre_tool_thought=diagnosis.pre_tool_thought,
        post_tool_thought=diagnosis.post_tool_thought,
        tool_calls=diagnosis.tool_calls,
        react_steps=diagnosis.react_steps,
        revision_turn=diagnosis.revision_turn,
        details={
            "threat_type": diagnosis.threat_type,
            "is_threat": diagnosis.is_threat,
            "confidence": diagnosis.confidence,
            "target_ip": diagnosis.target_ip,
            "candidate_action": diagnosis.candidate_action,
            "forensic_evidence": diagnosis.forensic_evidence
        }
    )

    # 3. MÜFETTİŞ ADIMI (LLM 2 - Denetim & Veto-Revizyon Müzakeresi)
    t2 = time.time()
    proposals, verification = await asyncio.to_thread(
        responder.plan,
        diagnosis,
        latest_window,
        traffic_summary,
        diagnostician
    )
    plan_dur = round((time.time() - t2) * 1000, 1)

    critic_status = (
        "ALERT" if (diagnosis.is_threat and verification.verdict == "APPROVED")
        else ("WARN" if verification.verdict == "VETOED" else "NORMAL")
    )
    plan_summary = (
        f"Karar: {verification.verdict} ({verification.approved_action})"
        if diagnosis.is_threat
        else "Sistem Normal (Onaylandı)"
    )

    plan_detail = AgentStepDetail(
        agent="MÜFETTİŞ (LLM 2)",
        status=critic_status,
        duration_ms=plan_dur,
        summary=plan_summary,
        thought=verification.verifier_thought,
        pre_tool_thought=verification.pre_tool_thought,
        post_tool_thought=verification.post_tool_thought,
        tool_calls=verification.tool_calls,
        react_steps=verification.react_steps,
        is_red_line_rejection=verification.is_red_line_rejection,
        red_line_reason=verification.red_line_reason,
        details={
            "verdict": verification.verdict,
            "approved_action": verification.approved_action,
            "service_impact": verification.service_impact,
            "veto_reason": verification.veto_reason,
            "proposals": [p.model_dump() for p in proposals]
        }
    )

    # 4. UYGULAYICI ADIMI (KOD - Güvenlik Duvarı & Nginx Kural İcrası)
    t3 = time.time()
    exec_result = await asyncio.to_thread(executor.execute_proposals, proposals)
    exec_dur = round((time.time() - t3) * 1000, 1)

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
        exec_summary = "Müfettiş Vetosu (İşlem İptal)"
        exec_thought = f"Eylem Müfettiş tarafından veto edildi ({verification.veto_reason}); sistem güvenli gözlem modunda bırakıldı."
        exec_status = "WARN"
    else:
        exec_summary = "İşlem gerekmiyor (Gözlem)"
        exec_thought = "Tüm servisler sağlıklı ve trafik olağan eşikler dahilinde; aktif müdahale gerekmedi, sistem gözlem modunda."
        exec_status = "NORMAL"

    exec_detail = AgentStepDetail(
        agent="UYGULAYICI",
        status=exec_status,
        duration_ms=exec_dur,
        summary=exec_summary,
        thought=exec_thought,
        details={
            "executed_count": exec_result.get("executed_count", len([p for p in proposals if p.approved_by_guardrails])) if exec_result else len([p for p in proposals if p.approved_by_guardrails]),
            "errors": exec_result.get("errors", []) if exec_result else []
        }
    )

    total_dur = round((time.time() - cycle_start) * 1000, 1)

    # 5. Yapılandırılmış CycleRecord Oluştur ve Duruma Ekle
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
        executor_step=exec_detail,
        revision_count=diagnosis.revision_turn,
        is_routine=(hint.source == "routine"),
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


@asynccontextmanager
async def lifespan(app: FastAPI):
    global is_running
    is_running = True
    await asyncio.to_thread(executor.sync_quarantines_from_blocklist)

    # Bağımsız görevleri başlat
    obs_task = asyncio.create_task(observation_worker())
    routine_task = asyncio.create_task(routine_timer_worker())
    agent_task = asyncio.create_task(agent_worker_loop())

    # Başlangıçta derhal bir rutin döngü tetikle (dashboard boş kalmasın)
    await agent_event_queue.put(AgentEventHint(source="routine", reason="Sistem Açılışı Rutin Kontrolü", timestamp=time.time()))

    yield

    is_running = False
    obs_task.cancel()
    routine_task.cancel()
    agent_task.cancel()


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
        "history": system_state.window_history[-60:]
    }

@app.get("/api/dashboard/cycles")
def get_cycles():
    return {
        "cycles": list(reversed(system_state.cycles[-15:])),
        "total_cycles_count": system_state.cycle_counter - 1,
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
def trigger_chaos(mode: str = Query("fail", pattern="^(fail|latency|recover)$")):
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

@app.post("/api/simulation/reset")
def reset_simulation_state():
    """
    Test senaryoları arasında tam bağımsızlık için Gözlemci penceresi ve durum tamponlarını sıfırlar.
    """
    system_state.window_history.clear()
    system_state.raw_requests_buffer.clear()
    system_state.active_quarantines.clear()
    system_state.active_rate_limits.clear()
    system_state.is_alarm_active = False
    system_state.log_thought("SİSTEM", "Simülasyon durumu ve gözlemci pencereleri sıfırlandı.", level="INFO")
    return {"status": "state_cleared"}

if __name__ == "__main__":
    uvicorn.run("agents.main:app", host="0.0.0.0", port=8000, reload=False)

