"use client";

import React, { useState, useEffect } from "react";
import { 
  Shield, 
  Activity, 
  Server, 
  AlertTriangle, 
  Terminal, 
  Flame, 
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
  ChevronRight,
  ChevronDown,
  ChevronUp,
  ArrowRight,
  Filter,
  Eye,
  CheckCheck,
  Ban
} from "lucide-react";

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

interface AgentStepDetail {
  agent: string;
  status: "NORMAL" | "ALERT" | "WARN" | "SUCCESS";
  duration_ms: number;
  summary: string;
  thought?: string;
  pre_tool_thought?: string;
  post_tool_thought?: string;
  tool_calls?: Array<{ tool_name: string; arguments: any; output: any; duration_ms: number }>;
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
}

interface TopologyState {
  services: Record<string, boolean>;
  payment_backup_active: boolean;
  active_blocks_count: number;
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
  const [cycleFilter, setCycleFilter] = useState<"ALL" | "THREATS" | "NORMAL">("ALL");
  const [expandedCycleIds, setExpandedCycleIds] = useState<Record<number, boolean>>({});
  const [viewMode, setViewMode] = useState<"SMART" | "ALL_EXPANDED">("SMART");

  const API_BASE = "http://localhost:8000";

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
        if (topoRes) setTopology(topoRes);
        if (eventsRes.events) setEvents(eventsRes.events);
        if (eventsRes.active_quarantines) setQuarantines(eventsRes.active_quarantines);
        setLastUpdated(new Date().toLocaleTimeString());
      } catch (err) {
        // Backend connecting...
      }
    };

    fetchData();
    const interval = setInterval(fetchData, 1500);
    return () => clearInterval(interval);
  }, []);

  // Trigger attacks
  const handleAttack = async (type: string) => {
    setSimRunning(type);
    try {
      await fetch(`${API_BASE}/api/simulation/attack?attack_type=${type}&duration=6&rps=60`, {
        method: "POST",
      });
    } catch (e) {
      console.error(e);
    }
    setTimeout(() => setSimRunning(null), 6000);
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

  // Mini Sparkline SVG coordinates for throughput (req/s)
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
    <div className="min-h-screen p-4 md:p-6 lg:p-8 space-y-6 max-w-7xl mx-auto">
      {/* Header Bar */}
      <header className="flex flex-col md:flex-row md:items-center justify-between pb-4 border-b border-slate-800 gap-4">
        <div className="flex items-center gap-3">
          <div className="p-2.5 bg-gradient-to-br from-cyan-500 to-blue-600 rounded-xl text-white shadow-lg shadow-cyan-500/20">
            <Shield className="w-6 h-6" />
          </div>
          <div>
            <h1 className="text-xl md:text-2xl font-bold bg-gradient-to-r from-white via-slate-100 to-slate-400 bg-clip-text text-transparent">
              Otonom Ağ Savunma ve Tehdit Tespiti
            </h1>
            <p className="text-xs md:text-sm text-slate-400">
              Çok Ajanlı (MAPE-K) Kapalı Döngü Güvenlik ve Kendi Kendini İyileştirme Paneli
            </p>
          </div>
        </div>

        <div className="flex items-center gap-3 flex-wrap">
          <div className="flex items-center gap-2 px-3 py-1.5 rounded-full bg-slate-900 border border-slate-800 text-xs text-slate-300">
            <Cpu className="w-3.5 h-3.5 text-cyan-400" />
            <span>Ollama: <b>llama3.2:3b</b></span>
          </div>
          <div className="flex items-center gap-2 px-3 py-1.5 rounded-full bg-slate-900 border border-slate-800 text-xs text-slate-400">
            <Clock className="w-3.5 h-3.5 text-slate-500" />
            <span>Döngü Aralığı: <b className="text-slate-200">3 sn</b></span>
          </div>
          <div className="px-3 py-1.5 rounded-full bg-slate-900 border border-slate-800 text-xs text-slate-400">
            Son Güncelleme: <span className="text-slate-200">{lastUpdated || "Bağlanıyor..."}</span>
          </div>
        </div>
      </header>

      {/* Hero Live System Status Banner */}
      {hasActiveThreat ? (
        <div className="p-4 rounded-2xl bg-rose-950/40 border border-rose-500/60 shadow-xl shadow-rose-950/30 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div className="flex items-center gap-3">
            <span className="relative flex h-3.5 w-3.5">
              <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-rose-400 opacity-75"></span>
              <span className="relative inline-flex rounded-full h-3.5 w-3.5 bg-rose-500"></span>
            </span>
            <div>
              <div className="text-sm font-bold text-rose-200 flex items-center gap-2">
                <AlertTriangle className="w-4 h-4 text-rose-400" />
                AKTİF TEHDİT MÜDAHALESİ: {activeBlockedIps.join(", ")} IP Adresi Gateway Seviyesinde Engellendi
              </div>
              <div className="text-xs text-rose-300/80 mt-0.5">
                Teşhis Ajanı (Llama 3.2 3B) saldırıyı doğruladı, Guardrail onayladı ve Nginx dinamik blocklist kuralı uygulandı.
              </div>
            </div>
          </div>
          <div className="flex items-center gap-2">
            <span className="px-3 py-1.5 rounded-lg bg-rose-900/60 border border-rose-700 text-xs font-mono font-bold text-rose-200">
              Karantina Devrede
            </span>
          </div>
        </div>
      ) : topology?.payment_backup_active ? (
        <div className="p-4 rounded-2xl bg-amber-950/40 border border-amber-500/60 shadow-xl shadow-amber-950/30 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div className="flex items-center gap-3">
            <RotateCcw className="w-5 h-5 text-amber-400 animate-spin" />
            <div>
              <div className="text-sm font-bold text-amber-200">
                ⚡ KENDİ KENDİNİ İYİLEŞTİRME (SELF-HEALING) DEVREDE
              </div>
              <div className="text-xs text-amber-300/80 mt-0.5">
                Ana Ödeme Servisi sağlık kontrolünden geçemedi. Sipariş Servisi trafiği kesintisiz biçimde Yedek Servise aktardı.
              </div>
            </div>
          </div>
          <span className="px-3 py-1.5 rounded-lg bg-amber-900/60 border border-amber-700 text-xs font-mono font-bold text-amber-200">
            Yedek Aktif
          </span>
        </div>
      ) : (
        <div className="p-3.5 rounded-2xl bg-emerald-950/30 border border-emerald-500/40 shadow-md shadow-emerald-950/20 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
          <div className="flex items-center gap-3">
            <span className="w-2.5 h-2.5 rounded-full bg-emerald-500 shadow-sm shadow-emerald-500"></span>
            <div>
              <span className="text-xs md:text-sm font-semibold text-emerald-200">
                🟢 Sistem Durumu: Normal ve Güvenli
              </span>
              <span className="text-xs text-emerald-400/80 ml-2 hidden sm:inline">
                Tüm mikroservisler ayakta, anomali tespit edilmedi, meşru kullanıcılar hizmet alıyor.
              </span>
            </div>
          </div>
          <div className="text-xs font-mono text-emerald-400 flex items-center gap-1.5">
            <CheckCheck className="w-4 h-4 text-emerald-400" /> Sıfır Saldırı / 0 Engelli IP
          </div>
        </div>
      )}

      {/* KPI Cards + Real-time Throughput Waveform */}
      <div className="grid grid-cols-2 md:grid-cols-6 gap-4">
        {/* Metric 1 */}
        <div className="p-4 rounded-xl bg-slate-900/60 border border-slate-800/80 shadow-sm backdrop-blur">
          <div className="text-xs text-slate-400 font-medium flex items-center justify-between">
            Trafik Hızı
            <Activity className="w-4 h-4 text-cyan-400" />
          </div>
          <div className="text-2xl font-bold text-white mt-2">
            {stats ? stats.req_per_sec.toFixed(1) : "0.0"} <span className="text-xs font-normal text-slate-500">req/s</span>
          </div>
          <div className="text-[11px] text-slate-400 mt-1">Pencere: 3 sn</div>
        </div>

        {/* Metric 2 */}
        <div className="p-4 rounded-xl bg-slate-900/60 border border-slate-800/80 shadow-sm backdrop-blur">
          <div className="text-xs text-slate-400 font-medium flex items-center justify-between">
            Tekil IP
            <Server className="w-4 h-4 text-blue-400" />
          </div>
          <div className="text-2xl font-bold text-white mt-2">
            {stats ? stats.unique_ips : 0}
          </div>
          <div className="text-[11px] text-slate-400 mt-1">
            Max IP: {stats ? stats.max_req_per_ip : 0}
          </div>
        </div>

        {/* Metric 3 */}
        <div className="p-4 rounded-xl bg-slate-900/60 border border-slate-800/80 shadow-sm backdrop-blur">
          <div className="text-xs text-slate-400 font-medium flex items-center justify-between">
            Hata Oranı
            <AlertTriangle className="w-4 h-4 text-amber-400" />
          </div>
          <div className="text-2xl font-bold text-white mt-2">
            %{stats ? (stats.error_rate * 100).toFixed(1) : "0.0"}
          </div>
          <div className="text-[11px] text-slate-400 mt-1">4xx & 5xx Yanıtlar</div>
        </div>

        {/* Metric 4 */}
        <div className="p-4 rounded-xl bg-slate-900/60 border border-slate-800/80 shadow-sm backdrop-blur">
          <div className="text-xs text-slate-400 font-medium flex items-center justify-between">
            Yetki Hatası
            <Lock className="w-4 h-4 text-rose-400" />
          </div>
          <div className="text-2xl font-bold text-white mt-2">
            %{stats ? (stats.auth_fail_rate * 100).toFixed(1) : "0.0"}
          </div>
          <div className="text-[11px] text-slate-400 mt-1">401/403 Şifre Hatası</div>
        </div>

        {/* Metric 5 */}
        <div className="p-4 rounded-xl bg-slate-900/60 border border-slate-800/80 shadow-sm backdrop-blur">
          <div className="text-xs text-slate-400 font-medium flex items-center justify-between">
            Aktif Blok
            <Ban className="w-4 h-4 text-emerald-400" />
          </div>
          <div className="text-2xl font-bold text-white mt-2">
            {topology ? topology.active_blocks_count : 0} <span className="text-xs font-normal text-slate-500">IP</span>
          </div>
          <div className="text-[11px] text-slate-400 mt-1">Nginx Blocklist</div>
        </div>

        {/* Real-Time Waveform Sparkline Card */}
        <div className="p-4 rounded-xl bg-slate-900/60 border border-slate-800/80 shadow-sm backdrop-blur col-span-2 md:col-span-1 flex flex-col justify-between">
          <div className="text-xs text-slate-400 font-medium flex items-center justify-between">
            Trafik Dalgası
            <span className="text-[10px] font-mono text-cyan-400">Canlı</span>
          </div>
          <div className="h-10 w-full mt-1">
            <svg viewBox="0 0 300 50" className="w-full h-full overflow-visible">
              <polyline
                fill="none"
                stroke="#06b6d4"
                strokeWidth="2.5"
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

      {/* Latency / Response Time Indicators */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        <div className="px-4 py-2.5 rounded-xl bg-slate-900/40 border border-slate-800/80 flex items-center justify-between text-xs">
          <span className="text-slate-400 flex items-center gap-1.5">
            <Clock className="w-3.5 h-3.5 text-cyan-400" /> LLM Teşhis Gecikmesi:
          </span>
          <span className="font-mono font-bold text-slate-200">
            {avgLlmLatency > 0 ? `${(avgLlmLatency / 1000).toFixed(2)} sn` : "Hesaplanıyor..."}
          </span>
        </div>

        <div className="px-4 py-2.5 rounded-xl bg-slate-900/40 border border-slate-800/80 flex items-center justify-between text-xs">
          <span className="text-slate-400 flex items-center gap-1.5">
            <Zap className="w-3.5 h-3.5 text-emerald-400" /> Nginx Kural İcrası:
          </span>
          <span className="font-mono font-bold text-slate-200">
            {avgExecLatency > 0 ? `${avgExecLatency} ms` : "< 100 ms"}
          </span>
        </div>

        <div className="px-4 py-2.5 rounded-xl bg-slate-900/40 border border-slate-800/80 flex items-center justify-between text-xs">
          <span className="text-slate-400 flex items-center gap-1.5">
            <Shield className="w-3.5 h-3.5 text-purple-400" /> Guardrail Denetimi:
          </span>
          <span className="font-mono font-bold text-emerald-400">
            Allowlist Aktif (%100 Güvenli)
          </span>
        </div>
      </div>

      {/* Main Section: Topology & Scenario Controller */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Topology Visualizer */}
        <div className="lg:col-span-2 p-5 rounded-2xl bg-slate-900/40 border border-slate-800/80 space-y-4">
          <div className="flex items-center justify-between">
            <h2 className="text-base font-semibold text-slate-100 flex items-center gap-2">
              <Server className="w-4 h-4 text-cyan-400" />
              Canlı Mikroservis Ağ Topolojisi
            </h2>
            <div className="flex items-center gap-3 text-xs text-slate-400">
              <span className="flex items-center gap-1.5"><span className="w-2 h-2 rounded-full bg-emerald-500"></span> Sağlıklı</span>
              <span className="flex items-center gap-1.5"><span className="w-2 h-2 rounded-full bg-rose-500"></span> Arızalı</span>
              <span className="flex items-center gap-1.5"><span className="w-2 h-2 rounded-full bg-amber-500"></span> Standby</span>
            </div>
          </div>

          <div className="p-6 bg-slate-950/70 border border-slate-800/80 rounded-xl relative overflow-hidden">
            <div className="grid grid-cols-3 gap-y-8 gap-x-4 items-center text-center">
              {/* Row 1: Traffic Sources */}
              <div className="flex flex-col items-center">
                <div className="p-3 bg-slate-900 border border-slate-700 rounded-xl shadow w-36">
                  <div className="text-[11px] font-bold text-cyan-400">Meşru Trafik</div>
                  <div className="text-xs text-slate-300">Locust (5 Kullanıcı)</div>
                  <div className="text-[10px] text-emerald-400 mt-1 font-mono">Trafik Akıyor</div>
                </div>
              </div>

              <div className="flex flex-col items-center">
                <div className="p-3 bg-cyan-950/40 border border-cyan-500/50 rounded-xl shadow-lg shadow-cyan-500/10 w-44">
                  <div className="text-xs font-bold text-white flex items-center justify-center gap-1">
                    <Shield className="w-3.5 h-3.5 text-cyan-400" /> Nginx Gateway
                  </div>
                  <div className="text-[11px] text-slate-300">Port 80 (JSON Log)</div>
                  <div className="text-[10px] text-emerald-400 font-mono mt-0.5">Dinamik Güvenlik Duvarı</div>
                </div>
              </div>

              <div className="flex flex-col items-center">
                <div className="p-3 bg-slate-900 border border-slate-700 rounded-xl shadow w-36">
                  <div className="text-[11px] font-bold text-rose-400">Saldırgan</div>
                  <div className="text-xs text-slate-300">Attacker Konteyner</div>
                  <div className="text-[10px] text-slate-400 mt-1 font-mono">İzole Ağda</div>
                </div>
              </div>

              {/* Row 2: Microservices */}
              <div className="flex flex-col items-center">
                <div className={`p-3 border rounded-xl shadow w-36 transition-all ${
                  topology?.services["auth-service"] ? "bg-slate-900 border-slate-700" : "bg-rose-950/40 border-rose-600"
                }`}>
                  <div className="text-[11px] font-bold text-slate-200">Auth Servisi</div>
                  <div className="text-[10px] text-slate-400">/login & /verify</div>
                  <div className="mt-1 flex items-center justify-center gap-1 text-[10px]">
                    {topology?.services["auth-service"] ? (
                      <span className="text-emerald-400 font-medium flex items-center gap-1"><CheckCircle2 className="w-3 h-3" /> Aktif</span>
                    ) : (
                      <span className="text-rose-400 font-medium flex items-center gap-1"><XCircle className="w-3 h-3" /> Arızalı</span>
                    )}
                  </div>
                </div>
              </div>

              <div className="flex flex-col items-center">
                <div className={`p-3 border rounded-xl shadow w-40 transition-all ${
                  topology?.services["order-service"] ? "bg-slate-900 border-slate-700" : "bg-rose-950/40 border-rose-600"
                }`}>
                  <div className="text-[11px] font-bold text-slate-200">Sipariş Servisi</div>
                  <div className="text-[10px] text-slate-400">/orders (İş Mantığı)</div>
                  <div className="mt-1 flex items-center justify-center gap-1 text-[10px]">
                    {topology?.services["order-service"] ? (
                      <span className="text-emerald-400 font-medium flex items-center gap-1"><CheckCircle2 className="w-3 h-3" /> Aktif</span>
                    ) : (
                      <span className="text-rose-400 font-medium flex items-center gap-1"><XCircle className="w-3 h-3" /> Arızalı</span>
                    )}
                  </div>
                </div>
              </div>

              <div className="flex flex-col items-center gap-2">
                <div className={`p-2.5 border rounded-xl shadow w-36 transition-all ${
                  topology?.services["payment-service"] 
                    ? "bg-slate-900 border-slate-700" 
                    : "bg-rose-950/60 border-rose-500 animate-pulse"
                }`}>
                  <div className="text-[11px] font-bold text-slate-200">Ödeme (Ana)</div>
                  <div className="text-[9px] text-slate-400">/pay</div>
                  <div className="text-[10px] mt-0.5 font-medium">
                    {topology?.services["payment-service"] ? (
                      <span className="text-emerald-400">Aktif</span>
                    ) : (
                      <span className="text-rose-400 font-bold">ÇÖKTÜ</span>
                    )}
                  </div>
                </div>

                <div className={`p-2.5 border rounded-xl shadow w-36 transition-all ${
                  topology?.payment_backup_active 
                    ? "bg-amber-950/60 border-amber-500 shadow-amber-500/20 shadow-md animate-bounce" 
                    : "bg-slate-950/60 border-slate-800 text-slate-500"
                }`}>
                  <div className="text-[11px] font-bold text-amber-300">Ödeme (Yedek)</div>
                  <div className="text-[9px] text-slate-400">Warm Standby</div>
                  <div className="text-[10px] mt-0.5 font-semibold">
                    {topology?.payment_backup_active ? (
                      <span className="text-amber-400">TRAFİK DEVREDE!</span>
                    ) : (
                      <span className="text-slate-500">Hazır Bekliyor</span>
                    )}
                  </div>
                </div>
              </div>
            </div>

            <div className="mt-6 pt-4 border-t border-slate-800/80 flex items-center justify-between text-xs text-slate-400">
              <div className="flex items-center gap-2">
                <span className="w-2 h-2 rounded-full bg-cyan-400 animate-ping"></span>
                <span>Otonom Savunma Ajanı (FastAPI MAPE-K): <b>Canlı İzliyor</b></span>
              </div>
              <div className="font-mono text-cyan-400">
                {topology?.payment_backup_active ? "UYARI: Trafik Yedek Servise Aktarılmış Durumda" : "Sistem Normal Çalışıyor"}
              </div>
            </div>
          </div>
        </div>

        {/* Demo Controller: Numbered 1-2-3-4 Jury Presentation Stepper */}
        <div className="p-5 rounded-2xl bg-slate-900/40 border border-slate-800/80 space-y-4 flex flex-col justify-between">
          <div>
            <h2 className="text-base font-semibold text-slate-100 flex items-center gap-2">
              <Zap className="w-4 h-4 text-amber-400" />
              Jüri Sunum Kılavuzu (Canlı Demo)
            </h2>
            <p className="text-xs text-slate-400 mt-1">
              Sunum anında jüriye senaryoları sırayla göstermek için aşağıdaki 4 adımı kullanabilirsiniz.
            </p>
          </div>

          <div className="space-y-2.5">
            <button
              onClick={() => handleAttack("dos")}
              disabled={simRunning !== null}
              className="w-full flex items-center justify-between p-3 rounded-xl bg-slate-900 hover:bg-slate-800 border border-slate-700/80 text-left transition disabled:opacity-50 group"
            >
              <div className="flex items-center gap-3">
                <span className="w-5 h-5 rounded-full bg-rose-500/20 text-rose-400 font-bold text-xs flex items-center justify-center border border-rose-500/40">1</span>
                <div>
                  <div className="text-xs font-semibold text-slate-200">Dalgalı DoS (Pulsating Wave)</div>
                  <div className="text-[11px] text-slate-400">Mikro-darbe dalgaları ve asimetrik ağır POST yükü</div>
                </div>
              </div>
              <Play className="w-3.5 h-3.5 text-slate-400 group-hover:text-cyan-400" />
            </button>

            <button
              onClick={() => handleAttack("bruteforce")}
              disabled={simRunning !== null}
              className="w-full flex items-center justify-between p-3 rounded-xl bg-slate-900 hover:bg-slate-800 border border-slate-700/80 text-left transition disabled:opacity-50 group"
            >
              <div className="flex items-center gap-3">
                <span className="w-5 h-5 rounded-full bg-amber-500/20 text-amber-400 font-bold text-xs flex items-center justify-center border border-amber-500/40">2</span>
                <div>
                  <div className="text-xs font-semibold text-slate-200">Akıllı Brute-Force (Credential Stuffing)</div>
                  <div className="text-[11px] text-slate-400">Sahte Chrome User-Agent, değişken jitter & sızıntı sözlüğü</div>
                </div>
              </div>
              <Play className="w-3.5 h-3.5 text-slate-400 group-hover:text-cyan-400" />
            </button>

            <button
              onClick={() => handleAttack("flash_crowd")}
              disabled={simRunning !== null}
              className="w-full flex items-center justify-between p-3 rounded-xl bg-slate-900 hover:bg-slate-800 border border-slate-700/80 text-left transition disabled:opacity-50 group"
            >
              <div className="flex items-center gap-3">
                <span className="w-5 h-5 rounded-full bg-emerald-500/20 text-emerald-400 font-bold text-xs flex items-center justify-center border border-emerald-500/40">3</span>
                <div>
                  <div className="text-xs font-semibold text-slate-200">Flash Crowd (Meşru İzdiham)</div>
                  <div className="text-[11px] text-slate-400">12+ tekil müşteri, %0 hata oranı (Müfettiş Veto Testi)</div>
                </div>
              </div>
              <Play className="w-3.5 h-3.5 text-slate-400 group-hover:text-cyan-400" />
            </button>

            <button
              onClick={() => handleAttack("scan")}
              disabled={simRunning !== null}
              className="w-full flex items-center justify-between p-3 rounded-xl bg-slate-900 hover:bg-slate-800 border border-slate-700/80 text-left transition disabled:opacity-50 group"
            >
              <div className="flex items-center gap-3">
                <span className="w-5 h-5 rounded-full bg-purple-500/20 text-purple-400 font-bold text-xs flex items-center justify-center border border-purple-500/40">4</span>
                <div>
                  <div className="text-xs font-semibold text-slate-200">OWASP Dizin Keşfi (Fuzzing)</div>
                  <div className="text-[11px] text-slate-400">Gobuster wordlist ile hassas (.env, git, sql) avı</div>
                </div>
              </div>
              <Play className="w-3.5 h-3.5 text-slate-400 group-hover:text-cyan-400" />
            </button>

            <div className="pt-2 border-t border-slate-800">
              <div className="text-[11px] font-semibold text-slate-400 mb-2">Adım 5: Kendi Kendini İyileştirme (Self-Healing)</div>
              <div className="grid grid-cols-2 gap-2">
                <button
                  onClick={() => handleChaos("fail")}
                  disabled={simRunning !== null}
                  className="p-2.5 rounded-lg bg-rose-950/40 hover:bg-rose-900/60 border border-rose-800/80 text-rose-200 text-xs font-medium text-center transition"
                >
                  ⚠️ Ödemeyi Çökert
                </button>
                <button
                  onClick={() => handleChaos("recover")}
                  disabled={simRunning !== null}
                  className="p-2.5 rounded-lg bg-emerald-950/40 hover:bg-emerald-900/60 border border-emerald-800/80 text-emerald-200 text-xs font-medium text-center transition"
                >
                  🔄 Ödemeyi İyileştir
                </button>
              </div>
            </div>
          </div>

          <div className="text-[11px] text-slate-500 font-mono text-center">
            {simRunning ? `Çalışıyor: ${simRunning.toUpperCase()} ...` : "Senaryo bekleniyor"}
          </div>
        </div>
      </div>

      {/* GROUPED MULTI-AGENT CYCLES SECTION */}
      <div className="p-5 rounded-2xl bg-slate-900/40 border border-slate-800/80 space-y-4">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-3">
          <div className="flex items-center gap-2.5">
            <Layers className="w-5 h-5 text-cyan-400" />
            <div>
              <h2 className="text-base font-bold text-slate-100 flex items-center gap-2">
                Ajan Döngüleri
              </h2>
              <p className="text-xs text-slate-400">
                Canlı yapay zeka analizleri, muhakeme akışı ve güvenlik kararları
              </p>
            </div>
          </div>

          {/* Controls: Filter Pills & View Mode */}
          <div className="flex items-center gap-2 flex-wrap">
            <div className="flex items-center gap-1.5 p-1 bg-slate-950/80 border border-slate-800 rounded-xl text-xs">
              <button
                onClick={() => setCycleFilter("ALL")}
                className={`px-3 py-1 rounded-lg transition ${cycleFilter === "ALL" ? "bg-slate-800 text-white font-medium" : "text-slate-400 hover:text-slate-200"}`}
              >
                Tümü ({cycles.length})
              </button>
              <button
                onClick={() => setCycleFilter("THREATS")}
                className={`px-3 py-1 rounded-lg transition ${cycleFilter === "THREATS" ? "bg-rose-950 text-rose-300 font-medium border border-rose-800" : "text-slate-400 hover:text-slate-200"}`}
              >
                🚨 Tehditler ({cycles.filter(c => c.threat_detected).length})
              </button>
              <button
                onClick={() => setCycleFilter("NORMAL")}
                className={`px-3 py-1 rounded-lg transition ${cycleFilter === "NORMAL" ? "bg-emerald-950 text-emerald-300 font-medium border border-emerald-800" : "text-slate-400 hover:text-slate-200"}`}
              >
                ✅ Güvenli ({cycles.filter(c => !c.threat_detected).length})
              </button>
            </div>

            <button
              onClick={() => setViewMode(viewMode === "SMART" ? "ALL_EXPANDED" : "SMART")}
              className="px-3 py-1.5 rounded-xl bg-slate-950/80 hover:bg-slate-800 border border-slate-800 text-xs text-slate-300 font-medium transition"
            >
              {viewMode === "SMART" ? "👁️ Tüm Detayları Aç" : "⚡ Akıllı Sade Görünüm"}
            </button>
          </div>
        </div>

        {/* List of Grouped Cycle Cards */}
        <div className="space-y-3 max-h-[650px] overflow-y-auto pr-1">
          {filteredCycles.length === 0 ? (
            <div className="text-slate-500 text-center py-16 text-sm">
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
                      ? "bg-slate-950/90 border-rose-900/70 shadow-lg shadow-rose-950/30" 
                      : "bg-slate-950/50 border-slate-800/70 hover:border-slate-700/80"
                  }`}
                >
                  {/* Collapsed Mode (Compact View) */}
                  {!expanded ? (
                    <div
                      onClick={() => toggleCycle(cycle.cycle_id)}
                      className="p-3.5 flex items-center justify-between cursor-pointer select-none text-xs gap-3"
                    >
                      <div className="flex items-center gap-3">
                        <span className="font-mono px-2 py-0.5 rounded bg-slate-900 text-cyan-400 font-bold border border-slate-800">
                          #{cycle.cycle_id}
                        </span>
                        <span className="text-slate-400 font-mono text-[11px]">{cycle.formatted_time}</span>
                        <span className="px-2.5 py-0.5 rounded-full text-[11px] font-medium bg-emerald-950 text-emerald-300 border border-emerald-800/80 flex items-center gap-1">
                          <CheckCheck className="w-3 h-3 text-emerald-400" /> GÜVENLİ TRAFİK
                        </span>
                        <span className="text-slate-400 truncate max-w-xs md:max-w-md hidden sm:inline text-[11px]">
                          {cycle.observer_step?.summary || "Normal trafik akışı"}
                        </span>
                      </div>

                      <div className="flex items-center gap-3">
                        <div className="flex items-center gap-2 font-mono text-[11px] text-slate-400 hidden lg:flex">
                          <span className="text-cyan-400">Gözlem: {obsMs}ms</span>
                          <span>•</span>
                          <span className="text-purple-400">LLM: {(diagMs / 1000).toFixed(2)}s</span>
                          <span>•</span>
                          <span className="text-emerald-400">Nginx: {execMs}ms</span>
                        </div>
                        <span className="font-mono text-slate-200 font-bold text-xs">{cycle.total_duration_ms} ms</span>
                        <ChevronDown className="w-4 h-4 text-slate-400" />
                      </div>
                    </div>
                  ) : (
                    /* Expanded Mode (Full MAPE-K Pipeline) */
                    <div className="p-4 space-y-3.5">
                      {/* Cycle Card Header */}
                      <div className="flex flex-col sm:flex-row sm:items-center justify-between pb-3 border-b border-slate-800/80 gap-2">
                        <div className="flex items-center gap-2.5">
                          <span className="font-mono text-xs px-2.5 py-1 rounded-md bg-slate-900 text-cyan-400 font-bold border border-slate-700">
                            Döngü #{cycle.cycle_id}
                          </span>
                          <span className="text-xs text-slate-400 font-mono">
                            {cycle.formatted_time}
                          </span>
                          {cycle.threat_detected ? (
                            <span className="px-2.5 py-0.5 rounded-full text-xs font-bold bg-rose-950 text-rose-300 border border-rose-800 flex items-center gap-1">
                              <AlertTriangle className="w-3 h-3 text-rose-400" />
                              {cycle.threat_type} TESPİT EDİLDİ
                            </span>
                          ) : (
                            <span className="px-2.5 py-0.5 rounded-full text-xs font-medium bg-emerald-950 text-emerald-300 border border-emerald-800 flex items-center gap-1">
                              <CheckCheck className="w-3 h-3 text-emerald-400" />
                              GÜVENLİ TRAFİK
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
                      <div className="grid grid-cols-1 md:grid-cols-4 gap-3">
                        {/* Step 1: Monitor (Observer) */}
                        <div className="p-3.5 rounded-xl bg-slate-900/60 border border-slate-800 flex flex-col justify-between">
                          <div>
                            <div className="flex items-center justify-between text-xs mb-2">
                              <span className="font-bold text-cyan-400 flex items-center gap-1.5">
                                <Eye className="w-3.5 h-3.5" /> Gözlem
                              </span>
                              <span className="text-[10px] font-mono text-slate-500">
                                {obsMs} ms
                              </span>
                            </div>
                            <div className="text-xs font-semibold text-slate-200">
                              {cycle.observer_step?.summary || "İzleme verisi alınıyor"}
                            </div>
                            {cycle.observer_step?.thought && (
                              <p className="mt-2 text-[11px] text-slate-400 leading-relaxed font-sans">
                                {cycle.observer_step.thought}
                              </p>
                            )}
                          </div>
                        </div>

                        {/* Step 2: Saldırı Analisti (LLM 1 - Threat Hunter) */}
                        <div className={`p-3.5 rounded-xl border flex flex-col justify-between ${
                          cycle.threat_detected 
                            ? "bg-purple-950/20 border-purple-800/80 text-purple-200" 
                            : "bg-slate-900/60 border-slate-800 text-slate-300"
                        }`}>
                          <div className="space-y-2">
                            <div className="flex items-center justify-between text-xs">
                              <span className="font-bold text-purple-400 flex items-center gap-1.5">
                                <BrainIcon className="w-3.5 h-3.5" /> Saldırı Analisti (LLM 1)
                              </span>
                              <span className="text-[10px] font-mono text-slate-500">
                                {diagMs} ms
                              </span>
                            </div>

                            <div className="flex items-center justify-between">
                              <span className={`text-xs font-bold ${cycle.threat_detected ? "text-rose-400" : "text-emerald-400"}`}>
                                {cycle.threat_detected ? `🚨 ${cycle.threat_type}` : "✅ GÜVENLİ"}
                              </span>
                              {cycle.diagnostician_step?.details?.confidence && (
                                <span className="text-[10px] font-mono text-purple-300 bg-purple-950/70 px-2 py-0.5 rounded border border-purple-800/70">
                                  %{Math.round(cycle.diagnostician_step.details.confidence * 100)} Güven
                                </span>
                              )}
                            </div>

                            {/* ReAct Stage 1: Pre-Tool Thought (Hipotez / Neden Araç Çağrıldı?) */}
                            {(cycle.diagnostician_step?.pre_tool_thought || cycle.diagnostician_step?.details?.pre_tool_thought) && (
                              <div className="p-2 rounded-lg bg-slate-950/80 border border-purple-900/60 text-[11px] space-y-0.5">
                                <div className="text-[9px] font-bold text-purple-300 uppercase flex items-center gap-1 font-mono">
                                  <span>💭 1. Hipotez (Tool Öncesi):</span>
                                </div>
                                <p className="text-purple-200/90 italic leading-snug">
                                  "{cycle.diagnostician_step?.pre_tool_thought || cycle.diagnostician_step?.details?.pre_tool_thought}"
                                </p>
                              </div>
                            )}

                            {/* Forensic Evidence Badge if available */}
                            {cycle.diagnostician_step?.details?.forensic_evidence && cycle.threat_detected && (
                              <div className="text-[10px] font-mono text-cyan-300 bg-cyan-950/60 p-1.5 rounded border border-cyan-800/70 flex items-center gap-1.5">
                                <span className="font-bold text-cyan-400">🛠️ Adli Delil:</span>
                                <span className="truncate">{cycle.diagnostician_step.details.forensic_evidence}</span>
                              </div>
                            )}

                            {/* ReAct Stage 2: Post-Tool Thought (Adli Sentez / Karar) */}
                            <div className="p-2 rounded-lg bg-slate-950/80 border border-purple-900/60 text-[11px] space-y-0.5">
                              <div className="text-[9px] font-bold text-purple-300 uppercase flex items-center gap-1 font-mono">
                                <span>⚖️ 2. Adli Sentez (Tool Sonrası):</span>
                              </div>
                              <p className="text-purple-100 leading-snug italic font-sans">
                                "{cycle.diagnostician_step?.post_tool_thought || cycle.diagnostician_step?.details?.post_tool_thought || cycle.diagnostician_step?.thought || "Analiz tamamlandı."}"
                              </p>
                            </div>
                          </div>
                        </div>

                        {/* Step 3: Güvenlik Müfettişi (LLM 2 - Safety Critic & Verifier) */}
                        <div className={`p-3.5 rounded-xl border flex flex-col justify-between ${
                          cycle.threat_detected 
                            ? "bg-amber-950/20 border-amber-800/80 text-amber-200" 
                            : "bg-slate-900/60 border-slate-800 text-slate-300"
                        }`}>
                          <div className="space-y-2">
                            <div className="flex items-center justify-between text-xs">
                              <span className="font-bold text-amber-400 flex items-center gap-1.5">
                                <Shield className="w-3.5 h-3.5" /> Güvenlik Müfettişi (LLM 2)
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
                                <span className={`text-[10px] font-mono px-2 py-0.5 rounded font-bold border ${
                                  cycle.responder_step.details.verdict === "APPROVED" 
                                    ? "bg-emerald-950 text-emerald-300 border-emerald-800"
                                    : "bg-rose-950 text-rose-300 border-rose-800"
                                }`}>
                                  {cycle.responder_step.details.verdict}
                                </span>
                              )}
                            </div>

                            {/* ReAct Stage 1: Pre-Tool Thought (Denetim Niyeti) */}
                            {(cycle.responder_step?.pre_tool_thought || cycle.responder_step?.details?.pre_tool_thought) && (
                              <div className="p-2 rounded-lg bg-slate-950/80 border border-amber-900/60 text-[11px] space-y-0.5">
                                <div className="text-[9px] font-bold text-amber-300 uppercase flex items-center gap-1 font-mono">
                                  <span>🔍 1. Denetim Hipotezi (Tool Öncesi):</span>
                                </div>
                                <p className="text-amber-200/90 italic leading-snug">
                                  "{cycle.responder_step?.pre_tool_thought || cycle.responder_step?.details?.pre_tool_thought}"
                                </p>
                              </div>
                            )}

                            {/* Service Impact Probe Badge */}
                            {cycle.responder_step?.details?.service_impact && (
                              <div className="text-[10px] font-mono text-amber-300 bg-amber-950/60 p-1.5 rounded border border-amber-800/70 flex items-center gap-1.5">
                                <span className="font-bold text-amber-400">🩺 Sistem Durumu:</span>
                                <span className="truncate">{cycle.responder_step.details.service_impact}</span>
                              </div>
                            )}

                            {/* ReAct Stage 2: Post-Tool Thought (Müfettiş Hükmü) */}
                            <div className="p-2 rounded-lg bg-slate-950/80 border border-amber-900/60 text-[11px] space-y-0.5">
                              <div className="text-[9px] font-bold text-amber-300 uppercase tracking-wide flex items-center gap-1 font-mono">
                                <span>⚖️ 2. Müfettiş Hükmü (Tool Sonrası):</span>
                              </div>
                              <p className="text-amber-100 leading-snug italic font-sans">
                                "{cycle.responder_step?.post_tool_thought || cycle.responder_step?.details?.post_tool_thought || cycle.responder_step?.thought || "Allowlist ve güvenlik politikası denetimi doğrulandı."}"
                              </p>
                            </div>
                          </div>
                        </div>

                        {/* Step 4: Execute (Executor) */}
                        <div className={`p-3.5 rounded-xl border flex flex-col justify-between ${
                          cycle.threat_detected 
                            ? "bg-emerald-950/20 border-emerald-800/80 text-emerald-200" 
                            : "bg-slate-900/60 border-slate-800 text-slate-300"
                        }`}>
                          <div>
                            <div className="flex items-center justify-between text-xs mb-2">
                              <span className="font-bold text-emerald-400 flex items-center gap-1.5">
                                <Zap className="w-3.5 h-3.5" /> Uygulayıcı
                              </span>
                              <span className="text-[10px] font-mono text-slate-500">
                                {execMs} ms
                              </span>
                            </div>
                            <div className="text-xs font-semibold text-slate-200">
                              {cycle.executor_step?.summary || "Sistem stabil"}
                            </div>
                            <div className="mt-2 text-[11px] text-slate-300 leading-relaxed bg-slate-950/70 p-2.5 rounded-lg border border-emerald-900/50">
                              <div className="text-[10px] font-bold text-emerald-300 uppercase tracking-wide mb-1">
                                ⚡ Ağ İcrası:
                              </div>
                              <p className="font-sans text-emerald-100/90">
                                {cycle.executor_step?.thought || "Nginx Gateway ve Docker konteyner kontrolleri doğrulandı."}
                              </p>
                            </div>
                          </div>
                        </div>
                      </div>

                      {/* Execution Latency Distribution Bar */}
                      <div className="pt-2 border-t border-slate-800/60">
                        <div className="flex items-center justify-between text-[10px] font-mono text-slate-400 mb-1">
                          <span>Süre Dağılımı (Milisaniye):</span>
                          <span>
                            Gözlem: {obsMs}ms | LLM: {diagMs}ms | Guardrail: {respMs}ms | İcra: {execMs}ms
                          </span>
                        </div>
                        <div className="w-full h-1.5 rounded-full overflow-hidden flex bg-slate-900 border border-slate-800">
                          <div style={{ width: `${obsPct}%` }} className="bg-cyan-500" title={`Gözlem: ${obsMs}ms`}></div>
                          <div style={{ width: `${diagPct}%` }} className="bg-purple-500" title={`LLM Teşhis: ${diagMs}ms`}></div>
                          <div style={{ width: `${respPct}%` }} className="bg-amber-500" title={`Guardrail: ${respMs}ms`}></div>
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

      {/* Incidents Table (Bottom) */}
      <div className="p-5 rounded-2xl bg-slate-900/40 border border-slate-800/80 space-y-4">
        <div className="flex items-center justify-between">
          <h2 className="text-base font-semibold text-slate-100 flex items-center gap-2">
            <Lock className="w-4 h-4 text-rose-400" />
            Aktif Karantina ve Engelli IP Kayıtları
          </h2>
          <span className="text-xs px-2.5 py-0.5 rounded-full bg-rose-950 text-rose-300 font-mono">
            {Object.keys(quarantines).length} Aktif Blok
          </span>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-3">
          {Object.keys(quarantines).length === 0 ? (
            <div className="col-span-4 text-slate-500 text-xs text-center py-6">
              Şu an karantinaya alınmış IP bulunmuyor (Ağ Güvenli).
            </div>
          ) : (
            Object.entries(quarantines).map(([ip, expiry], i) => (
              <div key={i} className="p-3 bg-slate-950/80 border border-rose-900/50 rounded-xl space-y-1">
                <div className="flex items-center justify-between">
                  <span className="font-mono text-xs font-bold text-rose-400">{ip}</span>
                  <span className="text-[10px] px-2 py-0.5 bg-rose-950 text-rose-300 rounded font-bold border border-rose-800">
                    ENGELLENDİ
                  </span>
                </div>
                <div className="text-[11px] text-slate-400">Nginx Gateway güvenlik kuralı</div>
                <div className="text-[10px] text-slate-500 font-mono">
                  Kalan Süre: {Math.max(0, Math.round(expiry - Date.now() / 1000))} saniye
                </div>
              </div>
            ))
          )}
        </div>
      </div>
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
