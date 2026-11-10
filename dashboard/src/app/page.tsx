"use client";

import React, { useState, useEffect } from "react";
import { 
  Shield, 
  Activity, 
  Server, 
  AlertTriangle, 
  Lock, 
  Zap, 
  RefreshCw, 
  CheckCircle2, 
  XCircle,
  Play,
  RotateCcw,
  Clock,
  Cpu,
  Layers,
  ChevronDown,
  ChevronUp,
  ArrowRight,
  Eye,
  CheckCheck,
  Ban,
  Bug,
  Trash2
} from "lucide-react";
import TopologyFlow from "./TopologyFlow";

interface WindowStats {
  timestamp: number;
  total_requests: number;
  req_per_sec: number;
  unique_ips: number;
  max_req_per_ip: number;
  error_rate: number;
  auth_fail_rate: number;
  unique_endpoints: number;
  top_ips: Array<{ ip: string; req_count: number; auth_fail_count: number }>;
}

interface ToolCallRecord {
  tool_name: string;
  arguments: Record<string, any>;
  output: any;
  duration_ms: number;
}

interface ReActStepRecord {
  step_number: number;
  thought: string;
  action: string;
  action_input: Record<string, any>;
  observation: any;
  duration_ms: number;
}

interface AgentStepDetail {
  agent: string;
  status: "NORMAL" | "ALERT" | "WARN" | "SUCCESS";
  duration_ms: number;
  summary: string;
  thought?: string;
  pre_tool_thought?: string;
  post_tool_thought?: string;
  tool_calls?: ToolCallRecord[];
  react_steps?: ReActStepRecord[];
  revision_turn?: number;
  is_red_line_rejection?: boolean;
  red_line_reason?: string;
  details: Record<string, any>;
}

interface CycleRecord {
  cycle_id: number;
  timestamp: number;
  formatted_time: string;
  total_duration_ms: number;
  threat_detected: boolean;
  threat_type: string;
  observer_step?: AgentStepDetail;
  diagnostician_step?: AgentStepDetail;
  responder_step?: AgentStepDetail;
  executor_step?: AgentStepDetail;
  revision_count?: number;
  is_routine?: boolean;
  red_line_triggered?: boolean;
  red_line_reason?: string;
  analyst_revisions?: AgentStepDetail[];
  verifier_revisions?: AgentStepDetail[];
}

interface RedLineRejection {
  timestamp: number;
  source: string;
  target: string;
  action: string;
  reason: string;
}

interface TopologyState {
  services: Record<string, boolean>;
  payment_backup_active: boolean;
  active_blocks_count: number;
  red_line_rejections?: RedLineRejection[];
}

interface EventRecord {
  event_id: string;
  timestamp: number;
  threat_type: string;
  target: string;
  action_taken: string;
  status: string;
  ttl_remaining: number;
  reasoning: string;
}

export default function Dashboard() {
  const [stats, setStats] = useState<WindowStats | null>(null);
  const [history, setHistory] = useState<WindowStats[]>([]);
  const [cycles, setCycles] = useState<CycleRecord[]>([]);
  const [topology, setTopology] = useState<TopologyState | null>(null);
  const [events, setEvents] = useState<EventRecord[]>([]);
  const [quarantines, setQuarantines] = useState<Record<string, number>>({});
  const [simRunning, setSimRunning] = useState<string | null>(null);
  const [lastUpdated, setLastUpdated] = useState<string>("");
  const [backendError, setBackendError] = useState<boolean>(false);
  const [cycleFilter, setCycleFilter] = useState<"ALL" | "THREATS" | "NORMAL">("ALL");
  const [expandedCycleIds, setExpandedCycleIds] = useState<Record<number, boolean>>({});
  const [viewMode, setViewMode] = useState<"SMART" | "ALL_EXPANDED">("SMART");
  const [isAgentBusy, setIsAgentBusy] = useState<boolean>(false);

  const API_BASE = process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000";

  // Polling data every 1.5 seconds
  useEffect(() => {
    const fetchData = async () => {
      try {
        const [statsRes, cyclesRes, topoRes, eventsRes] = await Promise.all([
          fetch(`${API_BASE}/api/dashboard/stats`).then((r) => r.json()),
          fetch(`${API_BASE}/api/dashboard/cycles`).then((r) => r.json()),
          fetch(`${API_BASE}/api/dashboard/topology`).then((r) => r.json()),
          fetch(`${API_BASE}/api/dashboard/events`).then((r) => r.json()),
        ]);

        if (statsRes.latest_window) setStats(statsRes.latest_window);
        if (statsRes.history) setHistory(statsRes.history);
        if (cyclesRes.cycles) setCycles(cyclesRes.cycles);
        if (cyclesRes.is_agent_busy !== undefined) setIsAgentBusy(cyclesRes.is_agent_busy);
        if (topoRes) setTopology(topoRes);
        if (eventsRes.events) setEvents(eventsRes.events);
        if (eventsRes.active_quarantines) setQuarantines(eventsRes.active_quarantines);
        setLastUpdated(new Date().toLocaleTimeString());
        setBackendError(false);
      } catch (err) {
        setBackendError(true);
        setTopology(null);
        setStats(null);
        setQuarantines({});
      }
    };

    fetchData();
    const interval = setInterval(fetchData, 1500);
    return () => clearInterval(interval);
  }, [API_BASE]);

  // Trigger attacks
  const handleAttack = async (type: string) => {
    setSimRunning(type);
    try {
      await fetch(`${API_BASE}/api/simulation/attack?attack_type=${type}&duration=8&rps=50`, {
        method: "POST",
      });
    } catch (e) {
      console.error(e);
    }
    setTimeout(() => setSimRunning(null), 8000);
  };

  // Trigger chaos
  const handleChaos = async (mode: string) => {
    setSimRunning(mode);
    try {
      await fetch(`${API_BASE}/api/simulation/chaos?mode=${mode}`, {
        method: "POST",
      });
    } catch (e) {
      console.error(e);
    }
    setTimeout(() => setSimRunning(null), 4000);
  };

  // Reset simulation state
  const handleReset = async () => {
    setSimRunning("reset");
    try {
      await fetch(`${API_BASE}/api/simulation/reset`, {
        method: "POST",
      });
    } catch (e) {
      console.error(e);
    }
    setTimeout(() => setSimRunning(null), 2000);
  };

  const filteredCycles = cycles.filter((c) => {
    if (cycleFilter === "THREATS") return c.threat_detected;
    if (cycleFilter === "NORMAL") return !c.threat_detected;
    return true;
  });

  // Calculate average agent latencies from recent cycles
  const recentValidCycles = cycles.slice(0, 10);
  const avgLlmLatency = recentValidCycles.length > 0 
    ? Math.round(recentValidCycles.reduce((acc, c) => acc + (c.diagnostician_step?.duration_ms || 0), 0) / recentValidCycles.length)
    : 0;
  const avgExecLatency = recentValidCycles.length > 0
    ? Math.round(recentValidCycles.reduce((acc, c) => acc + (c.executor_step?.duration_ms || 0), 0) / recentValidCycles.length)
    : 0;

  // Sparkline coordinates for throughput (req/s)
  const maxRps = Math.max(...history.map((h) => h.req_per_sec), 30);
  const sparklinePoints = history.map((h, idx) => {
    const x = (idx / Math.max(history.length - 1, 1)) * 300;
    const y = 50 - (h.req_per_sec / maxRps) * 45;
    return `${x},${Math.max(y, 4)}`;
  }).join(" ");

  // Toggle cycle expanded state
  const isCycleExpanded = (cycle: CycleRecord) => {
    if (viewMode === "ALL_EXPANDED") return true;
    if (cycle.threat_detected) return true; // Threats always auto-expanded
    return !!expandedCycleIds[cycle.cycle_id];
  };

  const toggleCycle = (cycleId: number) => {
    setExpandedCycleIds((prev) => ({
      ...prev,
      [cycleId]: !prev[cycleId],
    }));
  };

  const activeBlockedIps = Object.keys(quarantines);
  const hasActiveThreat = activeBlockedIps.length > 0;

  return (
    <div className="min-h-screen p-4 md:p-6 lg:p-8 space-y-5 max-w-7xl mx-auto">
      {/* 1. Clean, Minimal SOC Header Bar */}
      <header className="flex flex-col md:flex-row md:items-center justify-between pb-4 border-b border-slate-800 gap-4">
        <div className="flex items-center gap-3">
          <div className="p-2 bg-slate-800 border border-slate-700 rounded-lg text-slate-100">
            <Shield className="w-5 h-5 text-cyan-400" />
          </div>
          <div>
            <h1 className="text-lg md:text-xl font-bold text-slate-100 tracking-tight">
              Otonom Ağ Savunma ve Tehdit Tespiti
            </h1>
            <p className="text-xs text-slate-400">
              Çok Ajanlı (Multi-Agent ReAct) Güvenlik ve Kendi Kendini İyileştirme Paneli
            </p>
          </div>
        </div>

        <div className="flex items-center gap-2.5 flex-wrap">
          <div className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-900 border border-slate-800 text-xs text-slate-300">
            <Cpu className="w-3.5 h-3.5 text-cyan-400" />
            <span>Model: <b className="text-slate-100 font-mono">qwen3:4b (ReAct)</b></span>
          </div>

          {backendError ? (
            <div className="flex items-center gap-2 px-3 py-1.5 rounded-lg bg-slate-900 border border-slate-800 text-xs text-slate-500">
              <span className="w-2 h-2 rounded-full bg-slate-600"></span>
              <span>Ajan Çevrimdışı</span>
            </div>
          ) : isAgentBusy ? (
            <div className="flex items-center gap-2 px-3 py-1.5 rounded-lg bg-purple-950/70 border border-purple-800 text-xs text-purple-200">
              <RotateCcw className="w-3.5 h-3.5 animate-spin text-purple-400" />
              <span className="font-semibold">Ajan Analiz Yapıyor...</span>
            </div>
          ) : (
            <div className="flex items-center gap-2 px-3 py-1.5 rounded-lg bg-slate-900 border border-slate-800 text-xs text-slate-400">
              <span className="w-2 h-2 rounded-full bg-emerald-500"></span>
              <span>Ajan Hazır (İzleme Modu)</span>
            </div>
          )}

          <div className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-900 border border-slate-800 text-xs text-slate-400">
            <Clock className="w-3.5 h-3.5 text-slate-500" />
            <span>Döngü: <b className="text-slate-200 font-mono">3s / 30s</b></span>
          </div>

          <button
            onClick={handleReset}
            disabled={simRunning !== null}
            title="Tüm log pencerelerini, karantinaları ve hafızayı sıfırlar"
            className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700/80 text-xs text-slate-300 font-medium transition disabled:opacity-50"
          >
            <Trash2 className="w-3.5 h-3.5 text-slate-400" />
            <span>Sıfırla</span>
          </button>

          <div className="px-3 py-1.5 rounded-lg bg-slate-900 border border-slate-800 text-xs text-slate-400 font-mono">
            {lastUpdated || "Bağlanıyor..."}
          </div>
        </div>
      </header>

      {/* Backend Unreachable Alert Banner */}
      {backendError && (
        <div className="p-3.5 rounded-xl bg-amber-950/70 border border-amber-600/80 flex flex-col sm:flex-row sm:items-center justify-between gap-3 text-amber-200">
          <div className="flex items-center gap-2.5">
            <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0" />
            <div>
              <div className="text-xs font-bold">Savunma Ajanı API Servisine Bağlanılamıyor ({API_BASE})</div>
              <div className="text-[11px] text-amber-300/80">
                Lütfen Docker altyapısının veya `agents/main.py` servisinin ayakta olduğundan emin olun.
              </div>
            </div>
          </div>
          <span className="px-2.5 py-1 rounded bg-amber-900/60 border border-amber-700 text-[10px] font-mono font-bold text-amber-200">
            Bağlantı Bekleniyor
          </span>
        </div>
      )}

      {/* 2. Hero Live System Status Banner */}
      {backendError || !topology ? (
        <div className="p-3 rounded-xl bg-slate-900/60 border border-slate-800 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
          <div className="flex items-center gap-2.5">
            <span className="w-2 h-2 rounded-full bg-amber-500"></span>
            <div>
              <span className="text-xs font-semibold text-slate-300">
                Sistem Durumu: Çevrimdışı (API Bağlantısı Bekleniyor)
              </span>
              <span className="text-[11px] text-slate-500 ml-2 hidden sm:inline">
                Docker altyapısı veya Savunma Ajanı API servisi (`agents/main.py`) çalışmadığı için canlı veri alınamıyor.
              </span>
            </div>
          </div>
          <div className="text-xs font-mono text-amber-400 flex items-center gap-1.5">
            <AlertTriangle className="w-3.5 h-3.5" /> API Çevrimdışı
          </div>
        </div>
      ) : hasActiveThreat ? (
        <div className="p-3.5 rounded-xl bg-rose-950/40 border border-rose-800/80 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div className="flex items-center gap-2.5">
            <AlertTriangle className="w-4 h-4 text-rose-400 shrink-0" />
            <div>
              <div className="text-xs font-bold text-rose-200 flex items-center gap-2">
                AKTİF TEHDİT MÜDAHALESİ: {activeBlockedIps.join(", ")} IP Adresi Nginx Gateway Seviyesinde Engellendi
              </div>
              <div className="text-[11px] text-rose-300/80 mt-0.5">
                Saldırı Analisti ve Güvenlik Müfettişi tehdit paternini doğruladı. Nginx dinamik blocklist kuralı devrede.
              </div>
            </div>
          </div>
          <span className="px-2.5 py-1 rounded-lg bg-rose-900/70 border border-rose-700 text-xs font-mono font-bold text-rose-200 whitespace-nowrap">
            Karantina Devrede ({activeBlockedIps.length} IP)
          </span>
        </div>
      ) : topology?.payment_backup_active ? (
        <div className="p-3.5 rounded-xl bg-amber-950/40 border border-amber-700/80 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div className="flex items-center gap-2.5">
            <RotateCcw className="w-4 h-4 text-amber-400 shrink-0 animate-spin" />
            <div>
              <div className="text-xs font-bold text-amber-200">
                KENDİ KENDİNİ İYİLEŞTİRME (SELF-HEALING) DEVREDE
              </div>
              <div className="text-[11px] text-amber-300/80 mt-0.5">
                Birincil Ödeme Servisi sağlık kontrolünden geçemedi. Sipariş Servisi trafiği kesintisiz biçimde Yedek Servise yönlendirdi.
              </div>
            </div>
          </div>
          <span className="px-2.5 py-1 rounded-lg bg-amber-900/70 border border-amber-700 text-xs font-mono font-bold text-amber-200 whitespace-nowrap">
            Yedek Ödeme Aktif
          </span>
        </div>
      ) : (
        <div className="p-3 rounded-xl bg-emerald-950/30 border border-emerald-800/60 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
          <div className="flex items-center gap-2.5">
            <span className="w-2 h-2 rounded-full bg-emerald-500"></span>
            <div>
              <span className="text-xs font-semibold text-emerald-200">
                Sistem Durumu: Normal ve Güvenli
              </span>
              <span className="text-[11px] text-emerald-400/80 ml-2 hidden sm:inline">
                Tüm mikroservisler ayakta, anomali tespit edilmedi, meşru kullanıcılar hizmet alıyor.
              </span>
            </div>
          </div>
          <div className="text-xs font-mono text-emerald-400 flex items-center gap-1.5">
            <CheckCheck className="w-3.5 h-3.5" /> 0 Tehdit / 0 Engelli IP
          </div>
        </div>
      )}

      {/* 3. KPI Cards Strip + Waveform Sparkline */}
      <div className="grid grid-cols-2 md:grid-cols-5 gap-3">
        {/* Metric 1 */}
        <div className="p-3.5 rounded-xl bg-slate-900/70 border border-slate-800 flex flex-col justify-between">
          <div className="text-xs text-slate-400 font-medium flex items-center justify-between">
            Trafik Hızı
            <Activity className="w-4 h-4 text-cyan-400" />
          </div>
          <div className="text-2xl font-bold font-mono text-white mt-1.5">
            {stats ? stats.req_per_sec.toFixed(1) : "0.0"} <span className="text-xs font-normal text-slate-500">req/s</span>
          </div>
          <div className="text-[10px] font-mono text-slate-500 mt-1">Pencere: 3 sn</div>
        </div>

        {/* Metric 2 */}
        <div className="p-3.5 rounded-xl bg-slate-900/70 border border-slate-800 flex flex-col justify-between">
          <div className="text-xs text-slate-400 font-medium flex items-center justify-between">
            Tekil İstemci
            <Server className="w-4 h-4 text-blue-400" />
          </div>
          <div className="text-2xl font-bold font-mono text-white mt-1.5">
            {stats ? stats.unique_ips : 0} <span className="text-xs font-normal text-slate-500">IP</span>
          </div>
          <div className="text-[10px] font-mono text-slate-500 mt-1">
            Max Kaynak: {stats ? stats.max_req_per_ip : 0} req/3s
          </div>
        </div>

        {/* Metric 3 */}
        <div className="p-3.5 rounded-xl bg-slate-900/70 border border-slate-800 flex flex-col justify-between">
          <div className="text-xs text-slate-400 font-medium flex items-center justify-between">
            Hata Oranları
            <AlertTriangle className="w-4 h-4 text-amber-400" />
          </div>
          <div className="text-2xl font-bold font-mono text-white mt-1.5">
            %{stats ? (stats.error_rate * 100).toFixed(1) : "0.0"}
          </div>
          <div className="text-[10px] font-mono text-slate-500 mt-1">
            Yetki Hatası (401): %{stats ? (stats.auth_fail_rate * 100).toFixed(1) : "0.0"}
          </div>
        </div>

        {/* Metric 4 */}
        <div className="p-3.5 rounded-xl bg-slate-900/70 border border-slate-800 flex flex-col justify-between">
          <div className="text-xs text-slate-400 font-medium flex items-center justify-between">
            Aktif Bloklama
            <Ban className="w-4 h-4 text-rose-400" />
          </div>
          <div className="text-2xl font-bold font-mono text-white mt-1.5">
            {topology ? topology.active_blocks_count : 0} <span className="text-xs font-normal text-slate-500">IP</span>
          </div>
          <div className="text-[10px] font-mono text-slate-500 mt-1">Nginx Dinamik Kuralı</div>
        </div>

        {/* Metric 5: Sparkline */}
        <div className="p-3.5 rounded-xl bg-slate-900/70 border border-slate-800 col-span-2 md:col-span-1 flex flex-col justify-between">
          <div className="text-xs text-slate-400 font-medium flex items-center justify-between">
            Trafik Dalgası
            <span className="text-[10px] font-mono text-cyan-400">Canlı</span>
          </div>
          <div className="h-9 w-full mt-1">
            <svg viewBox="0 0 300 50" className="w-full h-full overflow-visible">
              <polyline
                fill="none"
                stroke="#06b6d4"
                strokeWidth="2"
                strokeLinecap="round"
                strokeLinejoin="round"
                points={sparklinePoints || "0,50 300,50"}
              />
            </svg>
          </div>
          <div className="text-[10px] text-slate-500 font-mono text-right">
            Tepe: {maxRps.toFixed(0)} req/s
          </div>
        </div>
      </div>

      {/* Latency / Execution Performance Strip */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
        <div className="px-3.5 py-2 rounded-lg bg-slate-900/50 border border-slate-800 flex items-center justify-between text-xs">
          <span className="text-slate-400 flex items-center gap-1.5">
            <Clock className="w-3.5 h-3.5 text-cyan-400" /> DL Teşhis Gecikmesi:
          </span>
          <span className="font-mono font-bold text-slate-200">
            {backendError ? "API Bekleniyor" : avgLlmLatency > 0 ? (avgLlmLatency < 1000 ? `${avgLlmLatency.toFixed(1)} ms` : `${(avgLlmLatency / 1000).toFixed(2)} sn`) : "< 1 ms"}
          </span>
        </div>

        <div className="px-3.5 py-2 rounded-lg bg-slate-900/50 border border-slate-800 flex items-center justify-between text-xs">
          <span className="text-slate-400 flex items-center gap-1.5">
            <Zap className="w-3.5 h-3.5 text-emerald-400" /> Nginx Kural İcrası:
          </span>
          <span className="font-mono font-bold text-slate-200">
            {backendError ? "API Bekleniyor" : avgExecLatency > 0 ? `${avgExecLatency} ms` : "< 50 ms"}
          </span>
        </div>

        <div className="px-3.5 py-2 rounded-lg bg-slate-900/50 border border-slate-800 flex items-center justify-between text-xs">
          <span className="text-slate-400 flex items-center gap-1.5">
            <Shield className="w-3.5 h-3.5 text-purple-400" /> Guardrail Koruması:
          </span>
          <span className={`font-mono font-bold ${backendError ? "text-slate-500" : "text-emerald-400"}`}>
            {backendError ? "API Bekleniyor" : "Allowlist Aktif (%100 Güvenli)"}
          </span>
        </div>
      </div>

      {/* 4. Main Section: Service Mesh & Self-Healing (Left) + Scenario Controller (Right) */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
        {/* Left Column: Service Mesh & Self-Healing Monitor */}
        <div className="lg:col-span-2 p-4 rounded-xl bg-slate-900/50 border border-slate-800 space-y-3">
          <div className="flex items-center justify-between pb-1 border-b border-slate-800/80">
            <h2 className="text-sm font-semibold text-slate-100 flex items-center gap-2">
              <Server className="w-4 h-4 text-cyan-400" />
              Mikroservis Altyapısı ve Self-Healing Takip Paneli
            </h2>
            <span className="text-[10px] font-mono text-slate-500">
              5 Konteyner • Port 80
            </span>
          </div>

          <TopologyFlow topology={topology} simRunning={simRunning} isBackendDown={backendError} />
        </div>

        {/* Right Column: Scenario & Test Controller */}
        <div className="p-4 rounded-xl bg-slate-900/50 border border-slate-800 space-y-3.5 flex flex-col justify-between">
          <div>
            <h2 className="text-sm font-semibold text-slate-100 flex items-center gap-2">
              <Zap className="w-4 h-4 text-amber-400" />
              Jüri Sunum & Test Kontrolcüsü
            </h2>
            <p className="text-[11px] text-slate-400 mt-1">
              Sunum sırasında testleri canlı olarak tetiklemek için aşağıdaki adımları kullanabilirsiniz.
            </p>
          </div>

          <div className="space-y-2">
            {/* Attack Scenarios */}
            <div className="text-[10px] font-mono uppercase tracking-wider text-slate-400 font-bold">
              1. Siber Tehdit Simülasyonları:
            </div>

            <button
              onClick={() => handleAttack("dos")}
              disabled={simRunning !== null}
              className="w-full flex items-center justify-between p-2.5 rounded-lg bg-slate-950/80 hover:bg-slate-900 border border-slate-800 text-left transition disabled:opacity-50 group"
            >
              <div className="flex items-center gap-2.5">
                <span className="w-5 h-5 rounded bg-rose-950 text-rose-300 font-bold text-xs flex items-center justify-center border border-rose-800">1</span>
                <div>
                  <div className="text-xs font-semibold text-slate-200">Dalgalı DoS (Pulsating Wave)</div>
                  <div className="text-[10px] text-slate-400">Darbe dalgaları ve asimetrik ağır POST yükü</div>
                </div>
              </div>
              <Play className="w-3.5 h-3.5 text-slate-500 group-hover:text-cyan-400" />
            </button>

            <button
              onClick={() => handleAttack("bruteforce")}
              disabled={simRunning !== null}
              className="w-full flex items-center justify-between p-2.5 rounded-lg bg-slate-950/80 hover:bg-slate-900 border border-slate-800 text-left transition disabled:opacity-50 group"
            >
              <div className="flex items-center gap-2.5">
                <span className="w-5 h-5 rounded bg-amber-950 text-amber-300 font-bold text-xs flex items-center justify-center border border-amber-800">2</span>
                <div>
                  <div className="text-xs font-semibold text-slate-200">Akıllı Brute-Force (Credential Stuffing)</div>
                  <div className="text-[10px] text-slate-400">Sahte Chrome User-Agent, değişken jitter</div>
                </div>
              </div>
              <Play className="w-3.5 h-3.5 text-slate-500 group-hover:text-cyan-400" />
            </button>

            <button
              onClick={() => handleAttack("scan")}
              disabled={simRunning !== null}
              className="w-full flex items-center justify-between p-2.5 rounded-lg bg-slate-950/80 hover:bg-slate-900 border border-slate-800 text-left transition disabled:opacity-50 group"
            >
              <div className="flex items-center gap-2.5">
                <span className="w-5 h-5 rounded bg-purple-950 text-purple-300 font-bold text-xs flex items-center justify-center border border-purple-800">3</span>
                <div>
                  <div className="text-xs font-semibold text-slate-200">OWASP Dizin Keşfi (Fuzzing)</div>
                  <div className="text-[10px] text-slate-400">Wordlist ile hassas (.env, git, sql) avı</div>
                </div>
              </div>
              <Play className="w-3.5 h-3.5 text-slate-500 group-hover:text-cyan-400" />
            </button>

            <button
              onClick={() => handleAttack("flash_crowd")}
              disabled={simRunning !== null}
              className="w-full flex items-center justify-between p-2.5 rounded-lg bg-slate-950/80 hover:bg-slate-900 border border-slate-800 text-left transition disabled:opacity-50 group"
            >
              <div className="flex items-center gap-2.5">
                <span className="w-5 h-5 rounded bg-emerald-950 text-emerald-300 font-bold text-xs flex items-center justify-center border border-emerald-800">4</span>
                <div>
                  <div className="text-xs font-semibold text-slate-200">Flash Crowd (Meşru İzdiham)</div>
                  <div className="text-[10px] text-slate-400">12+ tekil müşteri, %0 hata (Müfettiş Veto Testi)</div>
                </div>
              </div>
              <Play className="w-3.5 h-3.5 text-slate-500 group-hover:text-cyan-400" />
            </button>

            <button
              onClick={() => handleAttack("malware")}
              disabled={simRunning !== null}
              className="w-full flex items-center justify-between p-2.5 rounded-lg bg-slate-950/80 hover:bg-slate-900 border border-slate-800 text-left transition disabled:opacity-50 group"
            >
              <div className="flex items-center gap-2.5">
                <span className="w-5 h-5 rounded bg-violet-950 text-violet-300 font-bold text-xs flex items-center justify-center border border-violet-800">5</span>
                <div>
                  <div className="text-xs font-semibold text-slate-200">Enfekte Host (C2 & Sızıntı)</div>
                  <div className="text-[10px] text-slate-400">Sabit C2 beaconing, büyük veri sızdırma</div>
                </div>
              </div>
              <Play className="w-3.5 h-3.5 text-slate-500 group-hover:text-cyan-400" />
            </button>

            {/* Self-Healing Controls */}
            <div className="pt-2 border-t border-slate-800/80">
              <div className="text-[10px] font-mono uppercase tracking-wider text-slate-400 font-bold mb-1.5">
                2. Kendi Kendini İyileştirme (Self-Healing):
              </div>
              <div className="grid grid-cols-2 gap-2">
                <button
                  onClick={() => handleChaos("fail")}
                  disabled={simRunning !== null}
                  className="p-2 rounded-lg bg-rose-950/40 hover:bg-rose-900/60 border border-rose-800 text-rose-200 text-xs font-medium text-center transition disabled:opacity-50"
                >
                  ⚠️ Ödemeyi Çökert
                </button>
                <button
                  onClick={() => handleChaos("recover")}
                  disabled={simRunning !== null}
                  className="p-2 rounded-lg bg-emerald-950/40 hover:bg-emerald-900/60 border border-emerald-800 text-emerald-200 text-xs font-medium text-center transition disabled:opacity-50"
                >
                  🔄 Ödemeyi Kurtar
                </button>
              </div>
            </div>
          </div>

          <div className="p-2 rounded-lg bg-slate-950 border border-slate-800 text-[11px] text-slate-400 font-mono text-center">
            {simRunning ? `Test Yürütülüyor: ${simRunning.toUpperCase()} ...` : "Hazır (Senaryo Bekleniyor)"}
          </div>
        </div>
      </div>

      {/* 5. MULTI-AGENT KARAR DÖNGÜLERİ (Multi-Agent Cycle Audit) */}
      <div className="p-4 rounded-xl bg-slate-900/50 border border-slate-800 space-y-4">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-3 pb-2 border-b border-slate-800/80">
          <div className="flex items-center gap-2">
            <Layers className="w-4 h-4 text-cyan-400" />
            <div>
              <h2 className="text-sm font-bold text-slate-100 flex items-center gap-2">
                Ajan Karar Döngüleri (Multi-Agent Audit Log)
              </h2>
              <p className="text-xs text-slate-400">
                Gözlemci telemetrisi, Analist ReAct adımları, Müfettiş denetimi ve Nginx icra kayıtları
              </p>
            </div>
          </div>

          {/* Filter Pills & View Mode */}
          <div className="flex items-center gap-2 flex-wrap">
            <div className="flex items-center gap-1 p-1 bg-slate-950 border border-slate-800 rounded-lg text-xs">
              <button
                onClick={() => setCycleFilter("ALL")}
                className={`px-2.5 py-1 rounded transition ${cycleFilter === "ALL" ? "bg-slate-800 text-white font-medium" : "text-slate-400 hover:text-slate-200"}`}
              >
                Tümü ({cycles.length})
              </button>
              <button
                onClick={() => setCycleFilter("THREATS")}
                className={`px-2.5 py-1 rounded transition ${cycleFilter === "THREATS" ? "bg-rose-950 text-rose-300 font-medium border border-rose-800" : "text-slate-400 hover:text-slate-200"}`}
              >
                🚨 Tehditler ({cycles.filter(c => c.threat_detected).length})
              </button>
              <button
                onClick={() => setCycleFilter("NORMAL")}
                className={`px-2.5 py-1 rounded transition ${cycleFilter === "NORMAL" ? "bg-emerald-950 text-emerald-300 font-medium border border-emerald-800" : "text-slate-400 hover:text-slate-200"}`}
              >
                ✅ Güvenli ({cycles.filter(c => !c.threat_detected).length})
              </button>
            </div>

            <button
              onClick={() => setViewMode(viewMode === "SMART" ? "ALL_EXPANDED" : "SMART")}
              className="px-3 py-1.5 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-800 text-xs text-slate-300 font-medium transition"
            >
              {viewMode === "SMART" ? "👁️ Tümünü Aç" : "⚡ Akıllı Görünüm"}
            </button>
          </div>
        </div>

        {/* List of Grouped Cycle Cards */}
        <div className="space-y-2.5 max-h-[650px] overflow-y-auto pr-1">
          {filteredCycles.length === 0 ? (
            <div className="text-slate-500 text-center py-14 text-xs font-mono">
              Seçilen filtrede henüz döngü verisi bulunmuyor.
            </div>
          ) : (
            filteredCycles.map((cycle) => {
              const expanded = isCycleExpanded(cycle);
              const totalMs = cycle.total_duration_ms || 1;
              const obsMs = cycle.observer_step?.duration_ms || 15;
              const diagMs = cycle.diagnostician_step?.duration_ms || 1000;
              const respMs = cycle.responder_step?.duration_ms || 1;
              const execMs = cycle.executor_step?.duration_ms || 45;

              // Latency bar percentages
              const obsPct = Math.max((obsMs / totalMs) * 100, 3);
              const diagPct = Math.max((diagMs / totalMs) * 100, 3);
              const respPct = Math.max((respMs / totalMs) * 100, 1);
              const execPct = Math.max((execMs / totalMs) * 100, 3);

              return (
                <div
                  key={cycle.cycle_id}
                  className={`rounded-xl border transition-all ${
                    cycle.threat_detected 
                      ? "bg-slate-950 border-rose-900/80" 
                      : "bg-slate-950/70 border-slate-800 hover:border-slate-700"
                  }`}
                >
                  {/* Collapsed Mode (Compact View) */}
                  {!expanded ? (
                    <div
                      onClick={() => toggleCycle(cycle.cycle_id)}
                      className="p-3 flex items-center justify-between cursor-pointer select-none text-xs gap-3"
                    >
                      <div className="flex items-center gap-2.5 flex-wrap">
                        <span className="font-mono px-2 py-0.5 rounded bg-slate-900 text-cyan-400 font-bold border border-slate-800">
                          #{cycle.cycle_id}
                        </span>
                        <span className="text-slate-400 font-mono text-[11px]">{cycle.formatted_time}</span>
                        {cycle.threat_detected ? (
                          <span className={`px-2 py-0.5 rounded text-[11px] font-bold flex items-center gap-1 ${
                            cycle.threat_type === "MALWARE"
                              ? "bg-violet-950 text-violet-300 border border-violet-800"
                              : "bg-rose-950 text-rose-300 border border-rose-800"
                          }`}>
                            <AlertTriangle className={`w-3 h-3 ${cycle.threat_type === "MALWARE" ? "text-violet-400" : "text-rose-400"}`} /> {cycle.threat_type} TESPİTİ
                          </span>
                        ) : (
                          <span className="px-2 py-0.5 rounded text-[11px] font-medium bg-emerald-950 text-emerald-300 border border-emerald-800 flex items-center gap-1">
                            <CheckCheck className="w-3 h-3 text-emerald-400" /> GÜVENLİ TRAFİK
                          </span>
                        )}
                        {cycle.is_routine && (
                          <span className="px-2 py-0.5 rounded text-[10px] font-mono bg-slate-900 text-slate-400 border border-slate-800">
                            🕒 Rutin
                          </span>
                        )}
                        {cycle.revision_count !== undefined && cycle.revision_count > 1 && (
                          <span className="px-2 py-0.5 rounded text-[10px] font-mono bg-purple-950 text-purple-300 border border-purple-800 flex items-center gap-1 font-bold">
                            <RotateCcw className="w-2.5 h-2.5 text-purple-400" /> Tur {cycle.revision_count}
                          </span>
                        )}
                        {cycle.red_line_triggered && (
                          <span className="px-2 py-0.5 rounded text-[10px] font-mono bg-rose-950 text-rose-300 border border-rose-700 font-bold" title={cycle.red_line_reason}>
                            🛑 Kırmızı Çizgi Reddi
                          </span>
                        )}
                        <span className="text-slate-400 truncate max-w-xs md:max-w-md hidden sm:inline text-[11px]">
                          {cycle.observer_step?.summary || "Normal trafik akışı"}
                        </span>
                      </div>

                      <div className="flex items-center gap-3">
                        <div className="flex items-center gap-2 font-mono text-[11px] text-slate-400 hidden lg:flex">
                          <span className="text-cyan-400">Gözlem: {obsMs}ms</span>
                          <span>•</span>
                          <span className="text-purple-400">DL: {diagMs < 1000 ? `${diagMs}ms` : `${(diagMs / 1000).toFixed(2)}s`}</span>
                          <span>•</span>
                          <span className="text-emerald-400">İcra: {execMs}ms</span>
                        </div>
                        <span className="font-mono text-slate-200 font-bold text-xs">{cycle.total_duration_ms} ms</span>
                        <ChevronDown className="w-4 h-4 text-slate-400" />
                      </div>
                    </div>
                  ) : (
                    /* Expanded Mode (Full MAPE-K Pipeline) */
                    <div className="p-4 space-y-3">
                      {/* Cycle Card Header */}
                      <div className="flex flex-col sm:flex-row sm:items-center justify-between pb-2.5 border-b border-slate-800 gap-2">
                        <div className="flex items-center gap-2 flex-wrap">
                          <span className="font-mono text-xs px-2 py-0.5 rounded bg-slate-900 text-cyan-400 font-bold border border-slate-700">
                            Döngü #{cycle.cycle_id}
                          </span>
                          <span className="text-xs text-slate-400 font-mono">
                            {cycle.formatted_time}
                          </span>
                          {cycle.threat_detected ? (
                            <span className={`px-2 py-0.5 rounded text-xs font-bold flex items-center gap-1 ${
                              cycle.threat_type === "MALWARE"
                                ? "bg-violet-950 text-violet-300 border border-violet-800"
                                : "bg-rose-950 text-rose-300 border border-rose-800"
                            }`}>
                              <AlertTriangle className={`w-3 h-3 ${cycle.threat_type === "MALWARE" ? "text-violet-400" : "text-rose-400"}`} />
                              {cycle.threat_type} TESPİTİ
                            </span>
                          ) : (
                            <span className="px-2 py-0.5 rounded text-xs font-medium bg-emerald-950 text-emerald-300 border border-emerald-800 flex items-center gap-1">
                              <CheckCheck className="w-3 h-3 text-emerald-400" />
                              GÜVENLİ TRAFİK
                            </span>
                          )}
                          {cycle.is_routine ? (
                            <span className="px-2 py-0.5 rounded text-[11px] font-mono bg-slate-800 text-slate-300 border border-slate-700 flex items-center gap-1">
                              <Clock className="w-3 h-3 text-slate-400" /> Rutin Tarama
                            </span>
                          ) : (
                            <span className="px-2 py-0.5 rounded text-[11px] font-mono bg-cyan-950 text-cyan-300 border border-cyan-800 flex items-center gap-1">
                              <Zap className="w-3 h-3 text-cyan-400" /> Olay Tetikli
                            </span>
                          )}
                          {cycle.revision_count !== undefined && cycle.revision_count > 1 && (
                            <span className="px-2 py-0.5 rounded text-[11px] font-mono bg-purple-950 text-purple-300 border border-purple-800 flex items-center gap-1 font-bold">
                              <RotateCcw className="w-3 h-3 text-purple-400" /> Tur {cycle.revision_count} (Revizyon)
                            </span>
                          )}
                          {cycle.red_line_triggered && (
                            <span className="px-2 py-0.5 rounded text-[11px] font-mono bg-rose-950 text-rose-200 border border-rose-600 flex items-center gap-1 font-bold" title={cycle.red_line_reason}>
                              <Ban className="w-3.5 h-3.5 text-rose-400" /> Kırmızı Çizgi Reddi
                            </span>
                          )}
                        </div>

                        <div className="flex items-center gap-3">
                          <div className="text-xs text-slate-400 font-mono">
                            Toplam Süre: <span className="text-slate-200 font-bold">{cycle.total_duration_ms} ms</span>
                          </div>
                          {!cycle.threat_detected && viewMode === "SMART" && (
                            <button
                              onClick={() => toggleCycle(cycle.cycle_id)}
                              className="p-1 rounded hover:bg-slate-800 text-slate-400"
                            >
                              <ChevronUp className="w-4 h-4" />
                            </button>
                          )}
                        </div>
                      </div>

                      {/* 4 Agent Modular Steps Grid */}
                      <div className="grid grid-cols-1 md:grid-cols-4 gap-2.5">
                        {/* Step 1: Monitor (Observer) */}
                        <div className="p-3 rounded-lg bg-slate-900/70 border border-slate-800 flex flex-col justify-between">
                          <div>
                            <div className="flex items-center justify-between text-xs mb-1.5">
                              <span className="font-bold text-cyan-400 flex items-center gap-1.5">
                                <Eye className="w-3.5 h-3.5" /> Gözlem (Observer)
                              </span>
                              <span className="text-[10px] font-mono text-slate-500">
                                {obsMs} ms
                              </span>
                            </div>
                            <div className="text-xs font-semibold text-slate-200">
                              {cycle.observer_step?.summary || "İzleme verisi alınıyor"}
                            </div>
                            {cycle.observer_step?.thought && (
                              <p className="mt-1.5 text-[11px] text-slate-400 leading-relaxed font-sans">
                                {cycle.observer_step.thought}
                              </p>
                            )}
                          </div>
                        </div>

                        {/* Step 2: Saldırı Analisti (LLM 1 - Threat Hunter) */}
                        <div className={`p-3 rounded-lg border flex flex-col justify-between ${
                          cycle.threat_detected 
                            ? "bg-purple-950/20 border-purple-800/80 text-purple-200" 
                            : "bg-slate-900/70 border-slate-800 text-slate-300"
                        }`}>
                          <div className="space-y-1.5">
                            <div className="flex items-center justify-between text-xs">
                              <span className="font-bold text-purple-400 flex items-center gap-1.5">
                                <BrainIcon className="w-3.5 h-3.5" /> DL Analist (CNN-BiLSTM-Attn)
                              </span>
                              <span className="text-[10px] font-mono text-slate-500">
                                {diagMs} ms
                              </span>
                            </div>

                            <div className="flex items-center justify-between">
                              <span className={`text-xs font-bold ${
                                !cycle.threat_detected
                                  ? "text-emerald-400"
                                  : cycle.threat_type === "MALWARE"
                                  ? "text-violet-400"
                                  : "text-rose-400"
                              }`}>
                                {cycle.threat_detected ? `🚨 ${cycle.threat_type}` : "✅ GÜVENLİ"}
                              </span>
                              {cycle.diagnostician_step?.details?.confidence !== undefined && (
                                <span className="text-[10px] font-mono text-purple-300 bg-purple-950 px-1.5 py-0.5 rounded border border-purple-800">
                                  %{Math.round(cycle.diagnostician_step.details.confidence * 100)} Güven
                                </span>
                              )}
                            </div>

                            {/* Sequential ReAct Timeline Steps */}
                            <ReActStepsTimeline
                              steps={cycle.diagnostician_step?.react_steps}
                              theme="purple"
                              fallbackThought={cycle.diagnostician_step?.post_tool_thought || cycle.diagnostician_step?.thought}
                              evidence={cycle.diagnostician_step?.details?.forensic_evidence}
                            />

                            {/* Revision History Turn 1 (if this was a 2nd turn revision) */}
                            {cycle.analyst_revisions && cycle.analyst_revisions.length > 0 && (
                              <div className="mt-2 p-2 rounded bg-purple-950/40 border border-purple-800/70 text-[10px] font-mono space-y-1">
                                <span className="font-bold text-purple-300 flex items-center gap-1">
                                  <RotateCcw className="w-3 h-3 text-purple-400" /> Tur 1 Analiz Taslağı (Veto Edilen):
                                </span>
                                <p className="text-slate-300/90 italic">
                                  {cycle.analyst_revisions[0]?.summary || "İlk öneri incelendi"}
                                </p>
                              </div>
                            )}
                          </div>
                        </div>

                        {/* Step 3: Güvenlik Müfettişi (LLM 2 - Safety Critic & Verifier) */}
                        <div className={`p-3 rounded-lg border flex flex-col justify-between ${
                          cycle.threat_detected 
                            ? "bg-amber-950/20 border-amber-800/80 text-amber-200" 
                            : "bg-slate-900/70 border-slate-800 text-slate-300"
                        }`}>
                          <div className="space-y-1.5">
                            <div className="flex items-center justify-between text-xs">
                              <span className="font-bold text-amber-400 flex items-center gap-1.5">
                                <Shield className="w-3.5 h-3.5" /> Denetçi (Guardrail & Güven)
                              </span>
                              <span className="text-[10px] font-mono text-slate-500">
                                {respMs} ms
                              </span>
                            </div>
                            <div className="flex items-center justify-between">
                              <span className="text-xs font-semibold text-slate-200">
                                {cycle.responder_step?.summary || "Denetim Tamamlandı"}
                              </span>
                              {cycle.responder_step?.details?.verdict && (
                                <span className={`text-[10px] font-mono px-1.5 py-0.5 rounded font-bold border ${
                                  cycle.responder_step.details.verdict === "APPROVED" 
                                    ? "bg-emerald-950 text-emerald-300 border-emerald-800"
                                    : "bg-rose-950 text-rose-300 border-rose-800"
                                }`}>
                                  {cycle.responder_step.details.verdict}
                                </span>
                              )}
                            </div>

                            {/* Red Line Rejection Alert Banner if Triggered */}
                            {(cycle.responder_step?.is_red_line_rejection || cycle.red_line_triggered) && (
                              <div className="p-2 rounded bg-rose-950/90 border border-rose-600 text-rose-200 text-[10px] font-mono font-bold flex items-center gap-1.5">
                                <Ban className="w-3.5 h-3.5 text-rose-400 shrink-0" />
                                <span>🛑 KIRMIZI ÇİZGİ: {cycle.responder_step?.red_line_reason || cycle.red_line_reason || "Politika İhlali"}</span>
                              </div>
                            )}

                            {/* Service Impact Probe Badge */}
                            {cycle.responder_step?.details?.service_impact && (
                              <div className="text-[10px] font-mono text-amber-300 bg-amber-950/60 p-1.5 rounded border border-amber-800/70 flex items-center gap-1.5">
                                <span className="font-bold text-amber-400">Sistem:</span>
                                <span className="truncate">{cycle.responder_step.details.service_impact}</span>
                              </div>
                            )}

                            {/* Sequential ReAct Timeline Steps */}
                            <ReActStepsTimeline
                              steps={cycle.responder_step?.react_steps}
                              theme="amber"
                              fallbackThought={cycle.responder_step?.post_tool_thought || cycle.responder_step?.thought}
                            />

                            {/* Revision Veto Reason if available */}
                            {cycle.verifier_revisions && cycle.verifier_revisions.length > 0 && (
                              <div className="mt-2 p-2 rounded bg-amber-950/40 border border-amber-800/70 text-[10px] font-mono space-y-1">
                                <span className="font-bold text-amber-300 flex items-center gap-1">
                                  <AlertTriangle className="w-3 h-3 text-amber-400" /> Tur 1 Veto Gerekçesi:
                                </span>
                                <p className="text-amber-200 mt-0.5">
                                  {cycle.verifier_revisions[0]?.details?.veto_reason || cycle.verifier_revisions[0]?.summary || "İlk öneri veto edildi"}
                                </p>
                              </div>
                            )}
                          </div>
                        </div>

                        {/* Step 4: Execute (Executor) */}
                        <div className={`p-3 rounded-lg border flex flex-col justify-between ${
                          cycle.threat_detected 
                            ? "bg-emerald-950/20 border-emerald-800/80 text-emerald-200" 
                            : "bg-slate-900/70 border-slate-800 text-slate-300"
                        }`}>
                          <div>
                            <div className="flex items-center justify-between text-xs mb-1.5">
                              <span className="font-bold text-emerald-400 flex items-center gap-1.5">
                                <Zap className="w-3.5 h-3.5" /> Uygulayıcı (Executor)
                              </span>
                              <span className="text-[10px] font-mono text-slate-500">
                                {execMs} ms
                              </span>
                            </div>
                            <div className="text-xs font-semibold text-slate-200">
                              {cycle.executor_step?.summary || "Sistem stabil"}
                            </div>
                            <div className="mt-1.5 text-[11px] text-slate-300 leading-relaxed bg-slate-950 p-2 rounded border border-emerald-900/50">
                              <div className="text-[10px] font-bold text-emerald-400 uppercase tracking-wide mb-0.5">
                                Ağ İcrası:
                              </div>
                              <p className="font-sans text-emerald-100/90 text-[10px]">
                                {cycle.executor_step?.thought || "Nginx Gateway ve Docker konteyner kontrolleri doğrulandı."}
                              </p>
                            </div>
                          </div>
                        </div>
                      </div>

                      {/* Execution Latency Distribution Bar */}
                      <div className="pt-2 border-t border-slate-800/80">
                        <div className="flex items-center justify-between text-[10px] font-mono text-slate-400 mb-1">
                          <span>Süre Dağılımı:</span>
                          <span>
                            Gözlem: {obsMs}ms | DL Teşhis: {diagMs}ms | Denetim: {respMs}ms | İcra: {execMs}ms
                          </span>
                        </div>
                        <div className="w-full h-1.5 rounded-full overflow-hidden flex bg-slate-900 border border-slate-800">
                          <div style={{ width: `${obsPct}%` }} className="bg-cyan-500" title={`Gözlem: ${obsMs}ms`}></div>
                          <div style={{ width: `${diagPct}%` }} className="bg-purple-500" title={`DL Teşhis: ${diagMs}ms`}></div>
                          <div style={{ width: `${respPct}%` }} className="bg-amber-500" title={`Denetçi: ${respMs}ms`}></div>
                          <div style={{ width: `${execPct}%` }} className="bg-emerald-500" title={`İcra: ${execMs}ms`}></div>
                        </div>
                      </div>
                    </div>
                  )}
                </div>
              );
            })
          )}
        </div>
      </div>

      {/* 6. Incidents & Active Blocklist Table */}
      <div className="p-4 rounded-xl bg-slate-900/50 border border-slate-800 space-y-3">
        <div className="flex items-center justify-between pb-1 border-b border-slate-800/80">
          <h2 className="text-sm font-semibold text-slate-100 flex items-center gap-2">
            <Lock className="w-4 h-4 text-rose-400" />
            Aktif Karantina ve Engelli IP Kayıtları
          </h2>
          <span className="text-xs px-2 py-0.5 rounded bg-rose-950 text-rose-300 font-mono border border-rose-800">
            {Object.keys(quarantines).length} Aktif Blok
          </span>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-2.5">
          {Object.keys(quarantines).length === 0 ? (
            <div className="col-span-4 text-slate-500 text-xs text-center py-5 font-mono">
              Şu an karantinaya alınmış IP bulunmuyor (Ağ Güvenli).
            </div>
          ) : (
            Object.entries(quarantines).map(([ip, expiry], i) => (
              <div key={i} className="p-2.5 bg-slate-950 border border-rose-900/60 rounded-lg space-y-1">
                <div className="flex items-center justify-between">
                  <span className="font-mono text-xs font-bold text-rose-400">{ip}</span>
                  <span className="text-[10px] px-1.5 py-0.5 bg-rose-950 text-rose-300 rounded font-bold border border-rose-800">
                    ENGELLENDİ
                  </span>
                </div>
                <div className="text-[10px] text-slate-400">Nginx Gateway güvenlik kuralı</div>
                <div className="text-[10px] text-slate-500 font-mono">
                  Kalan Süre: {Math.max(0, Math.round(expiry - Date.now() / 1000))} saniye
                </div>
              </div>
            ))
          )}
        </div>
      </div>

      {/* 7. Red Line Rejections Audit Card if any */}
      {topology?.red_line_rejections && topology.red_line_rejections.length > 0 && (
        <div className="p-4 rounded-xl bg-rose-950/20 border border-rose-800/60 space-y-2.5">
          <div className="flex items-center justify-between pb-1 border-b border-rose-800/40">
            <h2 className="text-sm font-semibold text-rose-200 flex items-center gap-2">
              <Shield className="w-4 h-4 text-rose-400" />
              Sınırlandırılmış Özerklik: Kırmızı Çizgi Müdahale Kayıtları (Guardrail Redleri)
            </h2>
            <span className="text-xs px-2 py-0.5 rounded bg-rose-950 text-rose-300 font-mono border border-rose-800">
              {topology.red_line_rejections.length} Müdahale Engellendi
            </span>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-2.5">
            {topology.red_line_rejections.map((rej, idx) => (
              <div key={idx} className="p-2.5 bg-slate-950 border border-rose-900/60 rounded-lg space-y-1 text-xs">
                <div className="flex items-center justify-between">
                  <span className="font-mono font-bold text-rose-400">{rej.target}</span>
                  <span className="text-[10px] px-1.5 py-0.5 rounded bg-rose-950 text-rose-300 font-bold border border-rose-800">
                    {rej.source}
                  </span>
                </div>
                <div className="text-[11px] text-slate-300">İstenen Eylem: <b className="text-slate-100">{rej.action}</b></div>
                <div className="text-[10px] text-rose-300/90 font-mono bg-rose-950/40 p-1 rounded border border-rose-900/40">
                  🛑 {rej.reason}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}

function BrainIcon(props: React.SVGProps<SVGSVGElement>) {
  return (
    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" {...props}>
      <path d="M12 5a3 3 0 1 0-5.997.125 4 4 0 0 0-2.526 5.77 4 4 0 0 0 .556 6.588A4 4 0 1 0 12 18Z" />
      <path d="M12 5a3 3 0 1 1 5.997.125 4 4 0 0 1 2.526 5.77 4 4 0 0 1-.556 6.588A4 4 0 1 1 12 18Z" />
      <path d="M12 5v14" />
    </svg>
  );
}

function ReActStepsTimeline({
  steps,
  theme = "purple",
  fallbackThought,
  evidence,
}: {
  steps?: ReActStepRecord[];
  theme?: "purple" | "amber";
  fallbackThought?: string;
  evidence?: string;
}) {
  const isPurple = theme === "purple";
  const borderClass = isPurple ? "border-purple-900/50" : "border-amber-900/50";
  const textTitleClass = isPurple ? "text-purple-300" : "text-amber-300";
  const badgeClass = isPurple ? "bg-purple-950 text-purple-300 border-purple-800" : "bg-amber-950 text-amber-300 border-amber-800";

  if (!steps || steps.length === 0) {
    return (
      <div className="space-y-1.5">
        {evidence && (
          <div className="text-[10px] font-mono p-1.5 rounded bg-slate-950 border border-slate-800 text-cyan-300">
            <span className="font-bold text-cyan-400">Delil:</span> {evidence}
          </div>
        )}
        <div className={`p-2 rounded bg-slate-950 border ${borderClass} text-[11px]`}>
          <p className="text-slate-200/90 italic leading-snug">
            "{fallbackThought || "Analiz tamamlandı."}"
          </p>
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-1.5 mt-1">
      {steps.map((st) => {
        const isFinal = st.action === "final_decision";
        return (
          <div
            key={st.step_number}
            className={`p-2 rounded bg-slate-950 border ${
              isFinal
                ? isPurple
                  ? "border-purple-700 bg-purple-950/20"
                  : "border-amber-700 bg-amber-950/20"
                : borderClass
            } text-[11px] space-y-1`}
          >
            {/* Step header */}
            <div className="flex items-center justify-between border-b border-slate-800 pb-1">
              <span className="font-mono font-bold text-slate-200 flex items-center gap-1.5">
                <span className="w-4 h-4 rounded-full bg-slate-800 border border-slate-700 flex items-center justify-center text-[10px] text-cyan-400 font-mono font-bold">
                  {st.step_number}
                </span>
                {isFinal ? (
                  <span className={`text-[11px] font-bold ${textTitleClass}`}>
                    🏁 Nihai Karar
                  </span>
                ) : (
                  <span className="text-[11px] font-semibold text-cyan-300">
                    🛠️ Araç Çağrısı
                  </span>
                )}
              </span>
              <span className="font-mono text-[10px] text-slate-500">
                {st.duration_ms} ms
              </span>
            </div>

            {/* Düşünce (Thought) */}
            {st.thought && (
              <div className="space-y-0.5">
                <div className={`text-[9px] font-mono uppercase font-bold tracking-wider ${textTitleClass}`}>
                  Düşünce:
                </div>
                <p className="text-slate-200/90 italic leading-snug pl-1">
                  "{st.thought}"
                </p>
              </div>
            )}

            {/* Araç Çağrısı (Action) ve Gözlem (Observation) */}
            {!isFinal ? (
              <div className="space-y-1 pt-0.5">
                <div className="text-[10px] font-mono text-amber-300 bg-amber-950/40 p-1.5 rounded border border-amber-900/60 flex items-center justify-between gap-1 flex-wrap">
                  <div>
                    <span className="font-bold text-amber-400">Araç: </span>
                    <span className="font-semibold text-amber-200">{st.action}</span>
                  </div>
                  {st.action_input && Object.keys(st.action_input).length > 0 && (
                    <span className="text-slate-400 text-[9px] font-mono">
                      ({JSON.stringify(st.action_input)})
                    </span>
                  )}
                </div>

                {st.observation !== undefined && st.observation !== null && (
                  <div className="p-1.5 rounded bg-slate-900 border border-slate-800 font-mono text-[10px] text-slate-300 max-h-24 overflow-y-auto space-y-0.5">
                    <span className="text-cyan-400 font-bold block text-[9px] uppercase">
                      Gözlem Sonucu:
                    </span>
                    <pre className="whitespace-pre-wrap text-[10px] text-slate-300 font-mono">
                      {typeof st.observation === "object"
                        ? JSON.stringify(st.observation, null, 1)
                        : String(st.observation)}
                    </pre>
                  </div>
                )}
              </div>
            ) : (
              /* Nihai Karar Çıktısı */
              <div className={`p-1.5 rounded bg-slate-900 border ${badgeClass} text-[10px] font-mono space-y-0.5`}>
                <div className="flex items-center justify-between">
                  <span className="font-bold text-emerald-400">Hüküm & Eylem:</span>
                  {st.action_input?.threat_type && (
                    <span className="px-1.5 py-0.5 rounded bg-rose-950 text-rose-300 font-bold">
                      {st.action_input.threat_type}
                    </span>
                  )}
                  {st.action_input?.verdict && (
                    <span className={`px-1.5 py-0.5 rounded font-bold ${
                      st.action_input.verdict === "APPROVED" ? "bg-emerald-950 text-emerald-300" : "bg-rose-950 text-rose-300"
                    }`}>
                      {st.action_input.verdict}
                    </span>
                  )}
                </div>
                <div className="text-slate-300 flex items-center gap-2 flex-wrap">
                  <span>Eylem: <b className="text-cyan-300">{st.action_input?.candidate_action || st.action_input?.approved_action || "observe"}</b></span>
                  {st.action_input?.target_ip && <span>Hedef: <b className="text-rose-300">{st.action_input.target_ip}</b></span>}
                  {st.action_input?.target && <span>Hedef: <b className="text-rose-300">{st.action_input.target}</b></span>}
                </div>
              </div>
            )}
          </div>
        );
      })}
    </div>
  );
}
