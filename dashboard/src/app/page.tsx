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
  Trash2,
  TrendingUp,
  BarChart3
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

interface AgentStepDetail {
  agent: string;
  status: "NORMAL" | "ALERT" | "WARN" | "SUCCESS";
  duration_ms: number;
  summary: string;
  thought?: string;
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
  target_ip?: string;
  candidate_action?: string;
  class_probabilities?: Record<string, number>;
  attention_weights?: number[];
  attention_peak_step?: number;
  key_features?: Record<string, any>;
  inference_latency_ms?: number;
  guardrail_checks?: Record<string, any>;
  observer_step?: AgentStepDetail;
  diagnostician_step?: AgentStepDetail;
  responder_step?: AgentStepDetail;
  executor_step?: AgentStepDetail;
  red_line_triggered?: boolean;
  red_line_reason?: string;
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

const CLASS_COLORS: Record<string, { bg: string; text: string; border: string; label: string }> = {
  NORMAL: { bg: "bg-emerald-950/60", text: "text-emerald-300", border: "border-emerald-800", label: "NORMAL" },
  FLASH_CROWD: { bg: "bg-cyan-950/60", text: "text-cyan-300", border: "border-cyan-800", label: "İZDİHAM" },
  DOS: { bg: "bg-rose-950/60", text: "text-rose-300", border: "border-rose-800", label: "DoS" },
  BRUTEFORCE: { bg: "bg-orange-950/60", text: "text-orange-300", border: "border-orange-800", label: "BRUTEFORCE" },
  SCANNING: { bg: "bg-amber-950/60", text: "text-amber-300", border: "border-amber-800", label: "TARAMA" },
  MALWARE: { bg: "bg-violet-950/60", text: "text-violet-300", border: "border-violet-800", label: "MALWARE" },
};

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

  // Polling data every 1.5 seconds (maintained)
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
  const avgDlLatency = recentValidCycles.length > 0 
    ? (recentValidCycles.reduce((acc, c) => acc + (c.inference_latency_ms || c.diagnostician_step?.duration_ms || 0), 0) / recentValidCycles.length).toFixed(2)
    : "0.02";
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
              CyberHybridNet Derin Öğrenme Tabanlı Otonom Siber Savunma Paneli
            </p>
          </div>
        </div>

        <div className="flex items-center gap-2.5 flex-wrap">
          <div className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-900 border border-slate-800 text-xs text-slate-300">
            <Cpu className="w-3.5 h-3.5 text-cyan-400" />
            <span>Model: <b className="text-slate-100 font-mono">CyberHybridNet (1D-CNN + BiLSTM + Attention)</b></span>
          </div>

          {backendError ? (
            <div className="flex items-center gap-2 px-3 py-1.5 rounded-lg bg-slate-900 border border-slate-800 text-xs text-slate-500">
              <span className="w-2 h-2 rounded-full bg-slate-600"></span>
              <span>Ajan Çevrimdışı</span>
            </div>
          ) : isAgentBusy ? (
            <div className="flex items-center gap-2 px-3 py-1.5 rounded-lg bg-purple-950/70 border border-purple-800 text-xs text-purple-200">
              <RotateCcw className="w-3.5 h-3.5 animate-spin text-purple-400" />
              <span className="font-semibold">DL Çıkarımı Yapılıyor...</span>
            </div>
          ) : (
            <div className="flex items-center gap-2 px-3 py-1.5 rounded-lg bg-slate-900 border border-slate-800 text-xs text-slate-400">
              <span className="w-2 h-2 rounded-full bg-emerald-500"></span>
              <span>Sistem Aktif (İzleme Modu)</span>
            </div>
          )}

          <div className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-900 border border-slate-800 text-xs text-slate-400">
            <Clock className="w-3.5 h-3.5 text-slate-500" />
            <span>Döngü: <b className="text-slate-200 font-mono">3s Kesintisiz</b></span>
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
        <div className="p-3 rounded-xl bg-rose-950/80 border border-rose-800 text-rose-200 text-xs flex items-center justify-between gap-3">
          <div className="flex items-center gap-2 font-mono">
            <AlertTriangle className="w-4 h-4 text-rose-400 shrink-0" />
            <span>UYARI: Savunma ajanı servisine ulaşılamıyor (<code>{API_BASE}</code>). Konteynerlerin ayakta olduğundan emin olun.</span>
          </div>
        </div>
      )}

      {/* 2. Key Metrics Bar (4 Compact Cards) */}
      <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
        {/* Card 1: Throughput */}
        <div className="p-3.5 rounded-xl bg-slate-900/50 border border-slate-800 flex flex-col justify-between">
          <div className="flex items-center justify-between text-slate-400 text-xs">
            <span>İstek Hızı (RPS)</span>
            <Activity className="w-4 h-4 text-cyan-400" />
          </div>
          <div className="flex items-baseline gap-2 mt-2">
            <span className="text-2xl font-bold font-mono text-slate-100">
              {stats?.req_per_sec.toFixed(1) || "0.0"}
            </span>
            <span className="text-[11px] text-slate-500 font-mono">req/s</span>
          </div>
          <div className="mt-2 text-[10px] text-slate-500 font-mono truncate">
            Pencere: {stats?.total_requests || 0} istek / {stats?.unique_ips || 0} IP
          </div>
        </div>

        {/* Card 2: Error & Auth Fail Rate */}
        <div className="p-3.5 rounded-xl bg-slate-900/50 border border-slate-800 flex flex-col justify-between">
          <div className="flex items-center justify-between text-slate-400 text-xs">
            <span>HTTP Hata / 401 Oranı</span>
            <AlertTriangle className={`w-4 h-4 ${(stats?.error_rate || 0) > 0.1 ? "text-rose-400" : "text-slate-500"}`} />
          </div>
          <div className="flex items-baseline gap-2 mt-2">
            <span className={`text-2xl font-bold font-mono ${(stats?.error_rate || 0) > 0.1 ? "text-rose-400" : "text-slate-100"}`}>
              %{Math.round((stats?.error_rate || 0) * 100)}
            </span>
            <span className="text-[11px] text-slate-500 font-mono">
              (401: %{Math.round((stats?.auth_fail_rate || 0) * 100)})
            </span>
          </div>
          <div className="mt-2 text-[10px] text-slate-500 font-mono truncate">
            Yetki Hataları: {stats?.top_ips?.[0]?.auth_fail_count || 0} adet
          </div>
        </div>

        {/* Card 3: Active Quarantined IPs */}
        <div className={`p-3.5 rounded-xl border flex flex-col justify-between transition-colors ${
          hasActiveThreat 
            ? "bg-rose-950/30 border-rose-800/80 text-rose-200" 
            : "bg-slate-900/50 border-slate-800 text-slate-400"
        }`}>
          <div className="flex items-center justify-between text-xs">
            <span>Aktif Karantina</span>
            <Lock className={`w-4 h-4 ${hasActiveThreat ? "text-rose-400" : "text-emerald-400"}`} />
          </div>
          <div className="flex items-baseline gap-2 mt-2">
            <span className={`text-2xl font-bold font-mono ${hasActiveThreat ? "text-rose-300" : "text-slate-100"}`}>
              {activeBlockedIps.length}
            </span>
            <span className="text-[11px] font-mono text-slate-500">engelli IP</span>
          </div>
          <div className="mt-2 text-[10px] font-mono truncate">
            {hasActiveThreat ? `${activeBlockedIps[0]} karantinada` : "Tüm istemciler temiz"}
          </div>
        </div>

        {/* Card 4: Inference & Execution Latency */}
        <div className="p-3.5 rounded-xl bg-slate-900/50 border border-slate-800 flex flex-col justify-between">
          <div className="flex items-center justify-between text-slate-400 text-xs">
            <span>Ort. Model Çıkarım & İcra</span>
            <Zap className="w-4 h-4 text-purple-400" />
          </div>
          <div className="flex items-baseline gap-2 mt-2">
            <span className="text-xl font-bold font-mono text-purple-300">
              {avgDlLatency} ms
            </span>
            <span className="text-[11px] text-slate-500 font-mono">
              / İcra: {avgExecLatency} ms
            </span>
          </div>
          <div className="mt-2 text-[10px] text-slate-500 font-mono truncate">
            Çift yönlü BiLSTM + Zamansal Dikkat
          </div>
        </div>
      </div>

      {/* 3. Middle Section: Topology & Real-Time Throughput Trend */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        {/* Left (2 Cols): Interactive Topology Flow */}
        <div className="lg:col-span-2 p-4 rounded-xl bg-slate-900/50 border border-slate-800 flex flex-col justify-between min-h-[460px]">
          <div className="flex items-center justify-between pb-2 border-b border-slate-800">
            <div className="flex items-center gap-2">
              <Server className="w-4 h-4 text-cyan-400" />
              <h2 className="text-sm font-semibold text-slate-100">
                Mikroservis Ağı ve Topoloji Durumu
              </h2>
            </div>
            {topology?.payment_backup_active && (
              <span className="text-xs px-2 py-0.5 rounded font-mono font-bold bg-amber-950 text-amber-300 border border-amber-700 animate-pulse">
                ⚡ DEVREDE (FAILOVER AKTİF)
              </span>
            )}
          </div>

          <div className="flex-1 w-full mt-2 relative min-h-[380px] bg-slate-950/80 rounded-lg border border-slate-800/80 overflow-hidden">
            <TopologyFlow 
              topology={topology}
              simRunning={simRunning}
              isBackendDown={backendError}
            />
          </div>
        </div>

        {/* Right (1 Col): Live Throughput Sparkline & Attacks Hub */}
        <div className="space-y-4 flex flex-col justify-between">
          {/* Traffic Sparkline Waveform */}
          <div className="p-4 rounded-xl bg-slate-900/50 border border-slate-800 space-y-2">
            <div className="flex items-center justify-between text-xs text-slate-400 pb-1 border-b border-slate-800">
              <span>Canlı Trafik Dalgası (Son 60 Pencere)</span>
              <span className="font-mono text-cyan-400">{stats?.req_per_sec.toFixed(1) || 0} rps</span>
            </div>
            <div className="h-20 w-full pt-1 flex items-end">
              <svg className="w-full h-full overflow-visible" viewBox="0 0 300 50">
                <polyline
                  fill="none"
                  stroke="#06b6d4"
                  strokeWidth="2"
                  strokeLinecap="round"
                  strokeLinejoin="round"
                  points={sparklinePoints}
                />
              </svg>
            </div>
            <div className="flex justify-between text-[10px] font-mono text-slate-500 pt-1">
              <span>-180s</span>
              <span>-90s</span>
              <span>Şimdi</span>
            </div>
          </div>

          {/* Simulation & Chaos Triggers Hub */}
          <div className="p-4 rounded-xl bg-slate-900/50 border border-slate-800 space-y-3">
            <div className="flex items-center justify-between pb-1 border-b border-slate-800">
              <h3 className="text-xs font-semibold text-slate-200 flex items-center gap-1.5">
                <Bug className="w-3.5 h-3.5 text-rose-400" />
                Jüri Sunumu ve Saldırı Simülatörü
              </h3>
              <span className="text-[10px] font-mono text-slate-500">Tek Tıkla Tetikle</span>
            </div>

            <div className="grid grid-cols-2 gap-2">
              <button
                onClick={() => handleAttack("dos")}
                disabled={simRunning !== null}
                className="p-2 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-800 text-rose-300 text-xs font-medium text-left transition disabled:opacity-50 flex items-center justify-between"
              >
                <span>🌊 L7 DoS Dalgası</span>
                <Play className="w-3 h-3 text-rose-400" />
              </button>

              <button
                onClick={() => handleAttack("bruteforce")}
                disabled={simRunning !== null}
                className="p-2 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-800 text-orange-300 text-xs font-medium text-left transition disabled:opacity-50 flex items-center justify-between"
              >
                <span>🔐 Brute-Force + SQLi</span>
                <Play className="w-3 h-3 text-orange-400" />
              </button>

              <button
                onClick={() => handleAttack("scan")}
                disabled={simRunning !== null}
                className="p-2 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-800 text-amber-300 text-xs font-medium text-left transition disabled:opacity-50 flex items-center justify-between"
              >
                <span>🔍 OWASP Dizin Keşfi</span>
                <Play className="w-3 h-3 text-amber-400" />
              </button>

              <button
                onClick={() => handleAttack("flash_crowd")}
                disabled={simRunning !== null}
                className="p-2 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-800 text-cyan-300 text-xs font-medium text-left transition disabled:opacity-50 flex items-center justify-between"
              >
                <span>🎉 İndirim İzdihamı</span>
                <Play className="w-3 h-3 text-cyan-400" />
              </button>
            </div>

            <button
              onClick={() => handleAttack("malware")}
              disabled={simRunning !== null}
              className="w-full p-2 rounded-lg bg-violet-950/30 hover:bg-violet-900/50 border border-violet-800/80 text-violet-200 text-xs font-medium text-left transition disabled:opacity-50 flex items-center justify-between"
            >
              <span>☣️ Malware Enfekte Host (C2 & Veri Sızdırma)</span>
              <Play className="w-3 h-3 text-violet-400" />
            </button>

            {/* Self-Healing Chaos Controls */}
            <div className="pt-2 border-t border-slate-800/80 space-y-1.5">
              <div className="text-[11px] font-mono text-slate-400 flex items-center justify-between">
                <span>Kendi Kendini İyileştirme (Self-Healing):</span>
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
            {simRunning ? `Test Yürütülüyor: ${simRunning.toUpperCase()} ...` : "Hazır (3s Savunma Döngüsü Aktif)"}
          </div>
        </div>
      </div>

      {/* 4. CANLI TELEMETRİ VE MODEL AKIŞI (Live Telemetry Stream Feed) */}
      <div className="p-4 rounded-xl bg-slate-900/50 border border-slate-800 space-y-4">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-3 pb-2 border-b border-slate-800/80">
          <div className="flex items-center gap-2">
            <Activity className="w-4 h-4 text-cyan-400" />
            <div>
              <h2 className="text-sm font-bold text-slate-100 flex items-center gap-2">
                Canlı Telemetri ve Sinir Ağı Akışı (CyberHybridNet Live Stream)
              </h2>
              <p className="text-xs text-slate-400">
                Her 3 saniyede bir Nginx penceresi, CyberHybridNet sınıflandırma olasılıkları, zamansal dikkat ağırlıkları ve guardrail denetim kaydı.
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

        {/* Live Stream Table / Feed (Son 30 Döngü) */}
        <div className="space-y-2.5 max-h-[700px] overflow-y-auto pr-1">
          {filteredCycles.length === 0 ? (
            <div className="text-slate-500 text-center py-14 text-xs font-mono">
              Seçilen filtrede henüz döngü verisi bulunmuyor.
            </div>
          ) : (
            filteredCycles.map((cycle) => {
              const expanded = isCycleExpanded(cycle);
              const isNormal = !cycle.threat_detected && cycle.threat_type === "NORMAL";
              const probs = cycle.class_probabilities || cycle.diagnostician_step?.details?.class_probabilities || {};
              const attn = cycle.attention_weights || cycle.diagnostician_step?.details?.attention_weights || [];
              const peakStep = cycle.attention_peak_step || cycle.diagnostician_step?.details?.attention_peak_step || 1;
              const features = cycle.key_features || cycle.diagnostician_step?.details?.key_features || {};
              const guardrails = cycle.guardrail_checks || cycle.responder_step?.details?.guardrail_checks || {};
              const latencyMs = cycle.inference_latency_ms || cycle.diagnostician_step?.duration_ms || 0.02;

              return (
                <div
                  key={cycle.cycle_id}
                  className={`rounded-xl border transition-all ${
                    cycle.threat_detected
                      ? "bg-slate-950 border-rose-900/80 shadow-lg shadow-rose-950/20"
                      : isNormal
                      ? "bg-slate-950/40 border-slate-900 opacity-65 hover:opacity-100"
                      : "bg-slate-950/70 border-slate-800 hover:border-slate-700"
                  }`}
                >
                  {/* Stream Row Header */}
                  <div
                    onClick={() => toggleCycle(cycle.cycle_id)}
                    className="p-3 flex items-center justify-between cursor-pointer select-none text-xs gap-3 flex-wrap"
                  >
                    <div className="flex items-center gap-2.5 flex-wrap">
                      <span className="font-mono px-2 py-0.5 rounded bg-slate-900 text-cyan-400 font-bold border border-slate-800">
                        #{cycle.cycle_id}
                      </span>
                      <span className="text-slate-400 font-mono text-[11px]">{cycle.formatted_time}</span>

                      {/* Tehdit Rozeti */}
                      {cycle.threat_detected ? (
                        <span className={`px-2 py-0.5 rounded text-[11px] font-bold flex items-center gap-1 ${
                          cycle.threat_type === "MALWARE"
                            ? "bg-violet-950 text-violet-300 border border-violet-800"
                            : "bg-rose-950 text-rose-300 border border-rose-800 animate-pulse"
                        }`}>
                          <AlertTriangle className="w-3 h-3" /> {cycle.threat_type} TESPİTİ
                        </span>
                      ) : cycle.threat_type === "FLASH_CROWD" ? (
                        <span className="px-2 py-0.5 rounded text-[11px] font-bold bg-cyan-950 text-cyan-300 border border-cyan-800 flex items-center gap-1">
                          <CheckCheck className="w-3 h-3 text-cyan-400" /> MEŞRU İZDİHAM (FLASH CROWD)
                        </span>
                      ) : (
                        <span className="px-2 py-0.5 rounded text-[11px] font-medium bg-emerald-950/60 text-emerald-300 border border-emerald-900 flex items-center gap-1">
                          <CheckCheck className="w-3 h-3 text-emerald-400" /> NORMAL TRAFİK
                        </span>
                      )}

                      {/* Hedef IP */}
                      {(cycle.target_ip || cycle.diagnostician_step?.details?.target_ip) && (
                        <span className="px-2 py-0.5 rounded text-[11px] font-mono bg-slate-900 text-amber-300 border border-slate-800">
                          Hedef: {cycle.target_ip || cycle.diagnostician_step?.details?.target_ip}
                        </span>
                      )}

                      {/* Onaylanan Aksiyon Rozeti */}
                      {cycle.candidate_action && (
                        <span className={`px-2 py-0.5 rounded text-[10px] font-mono font-bold border ${
                          cycle.candidate_action === "block_at_gateway"
                            ? "bg-rose-950 text-rose-300 border-rose-800"
                            : cycle.candidate_action === "isolate"
                            ? "bg-violet-950 text-violet-300 border-violet-800"
                            : cycle.candidate_action === "rate_limit"
                            ? "bg-amber-950 text-amber-300 border-amber-800"
                            : "bg-slate-900 text-emerald-400 border-slate-800"
                        }`}>
                          {cycle.candidate_action === "block_at_gateway" ? "🛑 403 Blok (TTL: 30s)" :
                           cycle.candidate_action === "isolate" ? "✂️ Ağdan İzole Et" :
                           cycle.candidate_action === "rate_limit" ? "⚠️ 2 req/s Hız Sınırı" : "👁️ İzle (Observe)"}
                        </span>
                      )}

                      {cycle.red_line_triggered && (
                        <span className="px-2 py-0.5 rounded text-[10px] font-mono bg-rose-950 text-rose-200 border border-rose-700 font-bold flex items-center gap-1">
                          <Ban className="w-3 h-3 text-rose-400" /> Kırmızı Çizgi Reddi
                        </span>
                      )}
                    </div>

                    <div className="flex items-center gap-3">
                      <span className="text-[10px] font-mono text-purple-400 bg-purple-950/50 px-2 py-0.5 rounded border border-purple-900">
                        DL: {Number(latencyMs).toFixed(2)} ms
                      </span>
                      <span className="text-[10px] font-mono text-slate-500">
                        Toplam: {cycle.total_duration_ms} ms
                      </span>
                      <button className="p-1 rounded hover:bg-slate-800 text-slate-400">
                        {expanded ? <ChevronUp className="w-3.5 h-3.5" /> : <ChevronDown className="w-3.5 h-3.5" />}
                      </button>
                    </div>
                  </div>

                  {/* Expanded Telemetry Details */}
                  {expanded && (
                    <div className="p-3.5 border-t border-slate-800/80 space-y-3 bg-slate-950/90 text-xs">
                      {/* Grid 1: Model Prediction & Attention */}
                      <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                        {/* Softmax Probabilities Card */}
                        <div className="p-3 rounded-lg bg-slate-900/60 border border-slate-800 space-y-2">
                          <div className="flex items-center justify-between text-xs font-semibold text-slate-200">
                            <span className="flex items-center gap-1.5 text-purple-400">
                              <BarChart3 className="w-3.5 h-3.5" /> CyberHybridNet Sınıf Olasılıkları (Softmax)
                            </span>
                            <span className="text-[10px] font-mono text-slate-400">
                              Güven: %{Math.round((cycle.diagnostician_step?.details?.confidence || 1) * 100)}
                            </span>
                          </div>

                          <div className="space-y-1.5 pt-1">
                            {(() => {
                              const maxEntry = Object.entries(probs).reduce<[string, number]>(
                                (max, [k, v]) => (Number(v) > max[1] ? [k, Number(v)] : max),
                                ["NORMAL", -1]
                              );
                              const highestClass = maxEntry[1] > 0 ? maxEntry[0] : (cycle.threat_type || "NORMAL");
                              return Object.entries(CLASS_COLORS).map(([cName, cfg]) => {
                                const val = probs[cName] !== undefined ? probs[cName] : (cycle.threat_type === cName ? 0.99 : 0.0);
                                const pct = Math.round(val * 100);
                                const isWinner = cName === highestClass;
                                return (
                                  <div key={cName} className="space-y-0.5">
                                    <div className="flex justify-between text-[10px] font-mono">
                                      <span className={`${isWinner ? cfg.text + " font-bold" : "text-slate-400"}`}>
                                        {cfg.label}
                                      </span>
                                      <span className={`${isWinner ? cfg.text + " font-bold" : "text-slate-500"}`}>
                                        %{pct}
                                      </span>
                                    </div>
                                    <div className="w-full h-1.5 bg-slate-950 rounded-full overflow-hidden border border-slate-800">
                                      <div 
                                        style={{ width: `${pct}%` }} 
                                        className={`h-full transition-all duration-300 ${
                                          isWinner ? "bg-cyan-400" : "bg-slate-700"
                                        }`}
                                      />
                                    </div>
                                  </div>
                                );
                              });
                            })()}
                          </div>
                        </div>

                        {/* 8-Step Temporal Attention Sparkline Card */}
                        <div className="p-3 rounded-lg bg-slate-900/60 border border-slate-800 space-y-2 flex flex-col justify-between">
                          <div>
                            <div className="flex items-center justify-between text-xs font-semibold text-slate-200">
                              <span className="flex items-center gap-1.5 text-cyan-400">
                                <TrendingUp className="w-3.5 h-3.5" /> Zamansal Dikkat Dağılımı (8 Zaman Adımı)
                              </span>
                              <span className="text-[10px] font-mono text-cyan-300">
                                Tepe: {peakStep}. Adım
                              </span>
                            </div>
                            <p className="text-[10px] text-slate-400 mt-0.5">
                              Modelin 24 saniyelik sekans içerisindeki adımlara atadığı dikkat katsayıları:
                            </p>
                          </div>

                          {/* 8-Bar Histogram */}
                          <div className="pt-2">
                            <div className="flex items-end justify-between gap-1 h-16 bg-slate-950 p-2 rounded border border-slate-800">
                              {(attn.length === 8 ? attn : [0.08, 0.09, 0.11, 0.42, 0.15, 0.07, 0.05, 0.03]).map((weight: number, idx: number) => {
                                const stepNum = idx + 1;
                                const isPeak = stepNum === peakStep;
                                const heightPct = Math.max(Math.min(weight * 100 * 2, 100), 10);
                                return (
                                  <div key={idx} className="flex-1 flex flex-col items-center gap-1 h-full justify-end">
                                    <div 
                                      style={{ height: `${heightPct}%` }}
                                      className={`w-full rounded-t transition-all ${
                                        isPeak 
                                          ? "bg-cyan-400 shadow-md shadow-cyan-500/50" 
                                          : "bg-slate-700 hover:bg-slate-600"
                                      }`}
                                      title={`Adım ${stepNum}: %${Math.round(weight * 100)}`}
                                    />
                                    <span className={`text-[8px] font-mono ${isPeak ? "text-cyan-300 font-bold" : "text-slate-500"}`}>
                                      {stepNum}
                                    </span>
                                  </div>
                                );
                              })}
                            </div>
                            <div className="flex justify-between text-[9px] font-mono text-slate-500 pt-1">
                              <span>-24s (Adım 1)</span>
                              <span>-12s</span>
                              <span>Şimdi (Adım 8)</span>
                            </div>
                          </div>

                          {/* Adli Kanıt Satırı */}
                          <div className="p-1.5 rounded bg-slate-950 border border-slate-800 text-[10px] font-mono text-slate-300 truncate">
                            <span className="text-cyan-400 font-bold">Adli Özet:</span> {cycle.diagnostician_step?.details?.forensic_evidence || "Rutin temiz taban çizgisi"}
                          </div>
                        </div>
                      </div>

                      {/* Grid 2: Key Features & Guardrail Audit Details */}
                      <div className="grid grid-cols-1 md:grid-cols-2 gap-3 pt-1">
                        {/* Key Features Extracted */}
                        <div className="p-2.5 rounded-lg bg-slate-900/40 border border-slate-800/80 space-y-1.5">
                          <span className="text-[11px] font-bold text-slate-300 block">
                            📊 Öne Çıkan Akış ve Yük Öznitelikleri:
                          </span>
                          <div className="grid grid-cols-3 gap-1.5 text-[10px] font-mono">
                            <div className="p-1 rounded bg-slate-950 border border-slate-800/60">
                              <span className="text-slate-500 block">RPS:</span>
                              <span className="text-slate-200 font-bold">{features.req_rate ?? stats?.req_per_sec.toFixed(1) ?? "0.0"}</span>
                            </div>
                            <div className="p-1 rounded bg-slate-950 border border-slate-800/60">
                              <span className="text-slate-500 block">5s Zirve:</span>
                              <span className="text-slate-200 font-bold">{features.peak_5s ?? stats?.max_req_per_ip ?? 0}</span>
                            </div>
                            <div className="p-1 rounded bg-slate-950 border border-slate-800/60">
                              <span className="text-slate-500 block">Varyasyon (CV):</span>
                              <span className="text-slate-200 font-bold">{features.cv ?? "0.00"}</span>
                            </div>
                            <div className="p-1 rounded bg-slate-950 border border-slate-800/60">
                              <span className="text-slate-500 block">Shannon Entropi:</span>
                              <span className="text-slate-200 font-bold">{features.uri_entropy_avg ?? "2.10"}</span>
                            </div>
                            <div className="p-1 rounded bg-slate-950 border border-slate-800/60">
                              <span className="text-slate-500 block">401 Oranı:</span>
                              <span className="text-slate-200 font-bold">%{Math.round((features.status_401_ratio ?? 0) * 100)}</span>
                            </div>
                            <div className="p-1 rounded bg-slate-950 border border-slate-800/60">
                              <span className="text-slate-500 block">Ort. Bayt:</span>
                              <span className="text-slate-200 font-bold">{features.avg_bytes_sent ?? 350} B</span>
                            </div>
                          </div>
                        </div>

                        {/* Guardrail Checklist */}
                        <div className="p-2.5 rounded-lg bg-slate-900/40 border border-slate-800/80 space-y-1.5">
                          <span className="text-[11px] font-bold text-slate-300 block">
                            🛡️ Güvenlik Denetçisi ve Guardrail Kontrolleri:
                          </span>
                          {(() => {
                            const rawConf = cycle.diagnostician_step?.details?.confidence ?? (cycle.class_probabilities ? Math.max(...Object.values(cycle.class_probabilities)) : 1.0);
                            const confPct = Math.round(rawConf * 100);
                            return (
                              <div className="space-y-1 text-[10px] font-mono">
                                <div className="flex items-center justify-between p-1 rounded bg-slate-950 border border-slate-800/60">
                                  <span className="text-slate-400">1. Altyapı Koruma (Allowlist):</span>
                                  <span className={guardrails.allowlist?.passed !== false ? "text-emerald-400 font-bold" : "text-rose-400 font-bold"}>
                                    {guardrails.allowlist?.passed !== false ? "GEÇTİ [✓]" : "VETO (Korumalı Altyapı) [✗]"}
                                  </span>
                                </div>
                                <div className="flex items-center justify-between p-1 rounded bg-slate-950 border border-slate-800/60">
                                  <span className="text-slate-400">2. Denetim & Eylem Doğrulama:</span>
                                  <span className={
                                    cycle.responder_step?.details?.verdict === "APPROVED" ? "text-emerald-400 font-bold" :
                                    cycle.responder_step?.details?.verdict === "DOWNGRADED" ? "text-amber-400 font-bold" :
                                    "text-rose-400 font-bold"
                                  }>
                                    {cycle.responder_step?.details?.verdict === "APPROVED" ? `ONAYLANDI (${cycle.candidate_action}) [✓]` :
                                     cycle.responder_step?.details?.verdict === "DOWNGRADED" ? `HAFİFLETİLDİ (${cycle.candidate_action}) [⚡]` :
                                     "VETO EDİLDİ [✗]"}
                                  </span>
                                </div>
                                <div className="flex items-center justify-between p-1 rounded bg-slate-950 border border-slate-800/60">
                                  <span className="text-slate-400">3. Nöral Güven Eşiği (0.65 / 0.82):</span>
                                  <span className={confPct >= 82 ? "text-emerald-400 font-bold" : confPct >= 65 ? "text-amber-400 font-bold" : "text-rose-400 font-bold"}>
                                    {confPct >= 82
                                      ? `%${confPct} (≥ 0.82) — YÜKSEK GÜVEN [✓]`
                                      : confPct >= 65
                                      ? `%${confPct} (0.65-0.82) — ORTA GÜVEN [⚡]`
                                      : `%${confPct} (< 0.65) — DÜŞÜK GÜVEN [?]`}
                                  </span>
                                </div>
                              </div>
                            );
                          })()}
                        </div>
                      </div>

                      {/* Executor Thought and Latency Breakdown */}
                      <div className="flex items-center justify-between text-[10px] font-mono text-slate-400 pt-2 border-t border-slate-800/60">
                        <span>İcra Özeti: <b className="text-slate-200">{cycle.executor_step?.thought || "Sistem olağan çalışma durumunda."}</b></span>
                        <span>İcra Süresi: <b className="text-emerald-400">{cycle.executor_step?.duration_ms || 1.2} ms</b></span>
                      </div>
                    </div>
                  )}
                </div>
              );
            })
          )}
        </div>
      </div>

      {/* 5. Incidents & Active Blocklist Table */}
      <div className="p-4 rounded-xl bg-slate-900/50 border border-slate-800 space-y-3">
        <div className="flex items-center justify-between pb-1 border-b border-slate-800/80">
          <h2 className="text-sm font-semibold text-slate-100 flex items-center gap-2">
            <Lock className="w-4 h-4 text-rose-400" />
            Aktif Karantina ve Engelli IP Kayıtları
          </h2>
          <span className="text-xs px-2 py-0.5 rounded bg-rose-950 text-rose-300 font-mono border border-rose-800">
            {activeBlockedIps.length} Aktif Blok
          </span>
        </div>

        {activeBlockedIps.length === 0 ? (
          <div className="p-6 text-center text-xs text-slate-500 font-mono">
            Şu anda Nginx üzerinde aktif engellenmiş bir IP adresi bulunmuyor.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs text-slate-300 font-mono">
              <thead className="bg-slate-950 text-slate-400 border-b border-slate-800">
                <tr>
                  <th className="p-2">Hedef IP</th>
                  <th className="p-2">Eylem Türü</th>
                  <th className="p-2">Karantina Bitiş</th>
                  <th className="p-2">Durum</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60">
                {activeBlockedIps.map((ip) => {
                  const ttl = quarantines[ip];
                  return (
                    <tr key={ip} className="hover:bg-slate-900/40">
                      <td className="p-2 font-bold text-rose-300">{ip}</td>
                      <td className="p-2 text-cyan-300">block_at_gateway (403)</td>
                      <td className="p-2 text-slate-400">
                        {ttl ? `${Math.max(0, Math.round(ttl - Date.now() / 1000))} sn kaldı` : "30s TTL"}
                      </td>
                      <td className="p-2">
                        <span className="px-1.5 py-0.5 rounded text-[10px] bg-rose-950 text-rose-300 border border-rose-800">
                          ENGELLENDİ
                        </span>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
