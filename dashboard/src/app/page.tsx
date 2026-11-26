"use client";

import React, { useState, useEffect, useCallback } from "react";
import { WifiOff } from "lucide-react";
import Sidebar from "../components/Sidebar";
import TopBar from "../components/TopBar";
import OverviewTab from "../components/OverviewTab";
import XaiModelTab from "../components/XaiModelTab";
import ForensicsTab from "../components/ForensicsTab";
import TopologyFlow from "./TopologyFlow";
import type {
  TabKey,
  WindowStats,
  CycleRecord,
  EventRecord,
  TopologyState,
  ModelReport,
} from "../lib/types";

const API_BASE = process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000";

export default function DashboardPage() {
  const [activeTab, setActiveTab] = useState<TabKey>("overview");
  const [latestWindow, setLatestWindow] = useState<WindowStats | null>(null);
  const [history, setHistory] = useState<WindowStats[]>([]);
  const [cycles, setCycles] = useState<CycleRecord[]>([]);
  const [totalCyclesCount, setTotalCyclesCount] = useState<number>(0);
  const [events, setEvents] = useState<EventRecord[]>([]);
  const [quarantines, setQuarantines] = useState<Record<string, number>>({});
  const [rateLimits, setRateLimits] = useState<Record<string, number>>({});
  const [topology, setTopology] = useState<TopologyState | null>(null);
  const [modelReport, setModelReport] = useState<ModelReport | null>(null);

  const [isConnected, setIsConnected] = useState<boolean>(false);
  const [isPaused, setIsPaused] = useState<boolean>(false);
  const [isResetting, setIsResetting] = useState<boolean>(false);
  const [lastUpdated, setLastUpdated] = useState<string>("");

  const fetchModelReport = useCallback(async () => {
    try {
      const res = await fetch(`${API_BASE}/api/dashboard/model-report`, { cache: "no-store" });
      if (!res.ok) return;
      const data = await res.json();
      if (data?.available && data.report) {
        setModelReport(data.report as ModelReport);
      }
    } catch {
      // Backend henüz çevrimdışı olabilir; sessizce bekle.
    }
  }, []);

  const fetchLiveState = useCallback(async () => {
    try {
      const [statsRes, cyclesRes, eventsRes, topoRes] = await Promise.all([
        fetch(`${API_BASE}/api/dashboard/stats`, { cache: "no-store" }),
        fetch(`${API_BASE}/api/dashboard/cycles`, { cache: "no-store" }),
        fetch(`${API_BASE}/api/dashboard/events`, { cache: "no-store" }),
        fetch(`${API_BASE}/api/dashboard/topology`, { cache: "no-store" }),
      ]);

      if (!statsRes.ok || !cyclesRes.ok || !eventsRes.ok || !topoRes.ok) {
        setIsConnected(false);
        return;
      }

      const [statsData, cyclesData, eventsData, topoData] = await Promise.all([
        statsRes.json(),
        cyclesRes.json(),
        eventsRes.json(),
        topoRes.json(),
      ]);

      setLatestWindow(statsData.latest_window ?? null);
      setHistory(Array.isArray(statsData.history) ? statsData.history : []);
      setCycles(Array.isArray(cyclesData.cycles) ? cyclesData.cycles : []);
      setTotalCyclesCount(Number(cyclesData.total_cycles_count ?? 0));
      setEvents(Array.isArray(eventsData.events) ? eventsData.events : []);
      setQuarantines(eventsData.active_quarantines ?? {});
      setRateLimits(eventsData.active_rate_limits ?? {});
      setTopology(topoData ?? null);

      setIsConnected(true);
      setLastUpdated(new Date().toLocaleTimeString("tr-TR"));
    } catch {
      setIsConnected(false);
    }
  }, []);

  useEffect(() => {
    fetchLiveState();
    fetchModelReport();
  }, [fetchLiveState, fetchModelReport]);

  useEffect(() => {
    if (isConnected && !modelReport) {
      fetchModelReport();
    }
  }, [isConnected, modelReport, fetchModelReport]);

  useEffect(() => {
    if (isPaused) return;
    const timer = setInterval(fetchLiveState, 2500);
    return () => clearInterval(timer);
  }, [isPaused, fetchLiveState]);

  const handleTriggerScenario = async (
    attackType: string,
    duration: number
  ): Promise<{ ok: boolean; message: string }> => {
    try {
      const res = await fetch(
        `${API_BASE}/api/simulation/attack?attack_type=${encodeURIComponent(
          attackType
        )}&duration=${duration}`,
        { method: "POST" }
      );
      const data = await res.json();
      if (!res.ok || data.status === "error") {
        return { ok: false, message: data?.message || "Senaryo başlatılamadı." };
      }
      await fetchLiveState();
      return { ok: true, message: data?.message || `${attackType} başlatıldı (${duration}s).` };
    } catch {
      return { ok: false, message: "Savunma ajanı API sunucusuna ulaşılamadı." };
    }
  };

  const handleReset = async () => {
    setIsResetting(true);
    try {
      await fetch(`${API_BASE}/api/dashboard/reset`, { method: "POST" });
      await fetchLiveState();
    } finally {
      setIsResetting(false);
    }
  };

  const activeBlocksCount = Object.keys(quarantines).length + Object.keys(rateLimits).length;
  const threatCyclesCount = cycles.filter((c) => c.threat_detected).length;
  const hasActiveThreat = Boolean(cycles[0]?.threat_detected) || activeBlocksCount > 0;

  return (
    <div className="min-h-screen flex flex-col lg:flex-row bg-[#f8fafc] text-slate-900">
      <Sidebar
        activeTab={activeTab}
        onTabChange={setActiveTab}
        isConnected={isConnected}
        activeBlocksCount={activeBlocksCount}
        threatCyclesCount={threatCyclesCount}
      />

      <div className="flex-1 min-w-0 flex flex-col">
        <TopBar
          activeTab={activeTab}
          isConnected={isConnected}
          hasActiveThreat={hasActiveThreat}
          lastUpdated={lastUpdated}
          isPaused={isPaused}
          isResetting={isResetting}
          onTogglePause={() => setIsPaused((p) => !p)}
          onRefreshNow={() => {
            fetchLiveState();
            fetchModelReport();
          }}
          onReset={handleReset}
        />

        <main className="flex-1 p-5 max-w-[1600px] w-full mx-auto space-y-5">
          {!isConnected && (
            <div className="rounded-xl bg-amber-50 border border-amber-200 px-4 py-3 flex items-center justify-between gap-3 text-xs text-amber-900">
              <div className="flex items-center gap-2.5">
                <WifiOff className="w-4 h-4 text-amber-600 shrink-0" />
                <span>
                  Savunma ajanı API (<span className="font-mono font-semibold">{API_BASE}</span>)
                  şu anda yanıt vermiyor. Canlı telemetri ve simülatör için{" "}
                  <span className="font-mono font-semibold">docker compose up --build -d</span>{" "}
                  komutuyla konteynerleri başlatın.
                </span>
              </div>
              <button
                type="button"
                onClick={() => {
                  fetchLiveState();
                  fetchModelReport();
                }}
                className="px-2.5 py-1 rounded-md bg-white border border-amber-300 text-amber-900 font-medium hover:bg-amber-100 shrink-0"
              >
                Tekrar Dene
              </button>
            </div>
          )}

          {activeTab === "overview" && (
            <OverviewTab
              latestWindow={latestWindow}
              history={history}
              cycles={cycles}
              events={events}
              quarantines={quarantines}
              rateLimits={rateLimits}
              isConnected={isConnected}
              onTriggerScenario={handleTriggerScenario}
              onNavigateTab={setActiveTab}
            />
          )}

          {activeTab === "xai" && (
            <XaiModelTab cycles={cycles} modelReport={modelReport} />
          )}

          {activeTab === "forensics" && (
            <ForensicsTab cycles={cycles} totalCyclesCount={totalCyclesCount} />
          )}

          {activeTab === "topology" && (
            <TopologyFlow topology={topology} isConnected={isConnected} />
          )}
        </main>
      </div>
    </div>
  );
}
