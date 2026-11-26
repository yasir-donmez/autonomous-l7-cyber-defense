"use client";

import React, { useState } from "react";
import {
  Activity,
  Users,
  ShieldBan,
  Cpu,
  CheckCircle2,
  Play,
  Loader2,
  ArrowRight,
  Clock,
} from "lucide-react";
import TrafficChart from "./TrafficChart";
import {
  SCENARIO_GROUPS,
  ACTION_LABELS,
  getClassMeta,
  type WindowStats,
  type CycleRecord,
  type EventRecord,
  type TabKey,
} from "../lib/types";

interface OverviewTabProps {
  latestWindow: WindowStats | null;
  history: WindowStats[];
  cycles: CycleRecord[];
  events: EventRecord[];
  quarantines: Record<string, number>;
  rateLimits: Record<string, number>;
  isConnected: boolean;
  onTriggerScenario: (attackType: string, duration: number) => Promise<{ ok: boolean; message: string }>;
  onNavigateTab: (tab: TabKey) => void;
}

function formatRemainingSeconds(rawVal: number): number {
  if (rawVal > 1_000_000_000) {
    return Math.max(0, Math.round(rawVal - Date.now() / 1000));
  }
  return Math.max(0, Math.round(rawVal));
}

export default function OverviewTab({
  latestWindow,
  history,
  cycles,
  events,
  quarantines,
  rateLimits,
  isConnected,
  onTriggerScenario,
  onNavigateTab,
}: OverviewTabProps) {
  const [simDuration, setSimDuration] = useState<number>(15);
  const [runningScenario, setRunningScenario] = useState<string | null>(null);
  const [simFeedback, setSimFeedback] = useState<{ ok: boolean; message: string } | null>(null);

  const latestCycle = cycles[0] ?? null;
  const activeBlockEntries = Object.entries(quarantines);
  const activeLimitEntries = Object.entries(rateLimits);
  const totalEnforcements = activeBlockEntries.length + activeLimitEntries.length;

  const recentThreatCycles = cycles.filter((c) => c.threat_detected).slice(0, 5);

  const handleRun = async (id: string) => {
    setRunningScenario(id);
    setSimFeedback(null);
    const res = await onTriggerScenario(id, simDuration);
    setSimFeedback(res);
    setRunningScenario(null);
  };

  return (
    <div className="space-y-5">
      {/* Row 1: 4 Clean KPI Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        <div className="bg-white border border-slate-200 rounded-xl p-4 shadow-sm">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-slate-500">Anlık Trafik Hızı</span>
            <span className="p-1.5 rounded-lg bg-indigo-50 text-indigo-600">
              <Activity className="w-4 h-4" />
            </span>
          </div>
          <div className="mt-2 flex items-baseline gap-1.5 tabular-nums">
            <span className="text-2xl font-semibold text-slate-900">
              {latestWindow ? latestWindow.req_per_sec.toFixed(1) : "0.0"}
            </span>
            <span className="text-xs text-slate-400 font-medium">req/s</span>
          </div>
          <p className="text-[11px] text-slate-500 mt-1 tabular-nums">
            Son 3s pencerede {latestWindow?.total_requests ?? 0} istek
          </p>
        </div>

        <div className="bg-white border border-slate-200 rounded-xl p-4 shadow-sm">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-slate-500">Aktif Tekil İstemci</span>
            <span className="p-1.5 rounded-lg bg-sky-50 text-sky-600">
              <Users className="w-4 h-4" />
            </span>
          </div>
          <div className="mt-2 flex items-baseline gap-1.5 tabular-nums">
            <span className="text-2xl font-semibold text-slate-900">
              {latestWindow?.unique_ips ?? 0}
            </span>
            <span className="text-xs text-slate-400 font-medium">IP</span>
          </div>
          <p className="text-[11px] text-slate-500 mt-1 tabular-nums">
            En yoğun IP isteği: {latestWindow?.max_req_per_ip ?? 0} / 3s
          </p>
        </div>

        <div className="bg-white border border-slate-200 rounded-xl p-4 shadow-sm">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-slate-500">Aktif Gateway Kuralı</span>
            <span
              className={`p-1.5 rounded-lg ${
                totalEnforcements > 0
                  ? "bg-rose-50 text-rose-600"
                  : "bg-emerald-50 text-emerald-600"
              }`}
            >
              <ShieldBan className="w-4 h-4" />
            </span>
          </div>
          <div className="mt-2 flex items-baseline gap-1.5 tabular-nums">
            <span className="text-2xl font-semibold text-slate-900">{totalEnforcements}</span>
            <span className="text-xs text-slate-400 font-medium">IP</span>
          </div>
          <p className="text-[11px] text-slate-500 mt-1 tabular-nums">
            {activeBlockEntries.length} engel (deny) · {activeLimitEntries.length} hız sınırı
          </p>
        </div>

        <div className="bg-white border border-slate-200 rounded-xl p-4 shadow-sm">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-slate-500">Model Çıkarım Gecikmesi</span>
            <span className="p-1.5 rounded-lg bg-violet-50 text-violet-600">
              <Cpu className="w-4 h-4" />
            </span>
          </div>
          <div className="mt-2 flex items-baseline gap-1.5 tabular-nums">
            <span className="text-2xl font-semibold text-slate-900">
              {latestCycle?.inference_latency_ms !== undefined
                ? latestCycle.inference_latency_ms.toFixed(2)
                : "0.00"}
            </span>
            <span className="text-xs text-slate-400 font-medium">ms</span>
          </div>
          <p className="text-[11px] text-slate-500 mt-1 truncate">
            Son teşhis:{" "}
            <span className="font-medium text-slate-700">
              {latestCycle ? getClassMeta(latestCycle.threat_type).shortLabel : "Bekleniyor"}
            </span>
          </p>
        </div>
      </div>

      {/* Row 2: Chart & Active Enforcements (Left 8) + Scenario Simulator (Right 4) */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-start">
        <div className="lg:col-span-8 space-y-5">
          <TrafficChart history={history} />

          {/* Active Quarantines & Rate Limits */}
          <div className="bg-white border border-slate-200 rounded-xl p-5 shadow-sm">
            <div className="flex items-center justify-between mb-3">
              <div>
                <h3 className="text-sm font-semibold text-slate-900">
                  Aktif Karantina & Hız Sınırlama Kuralları
                </h3>
                <p className="text-xs text-slate-500">
                  Ağ Geçidi üzerinde şu anda uygulanan geçici kurallar (TTL geri sayımlı)
                </p>
              </div>
              <span className="text-xs font-medium text-slate-500 tabular-nums">
                {totalEnforcements} aktif kayıt
              </span>
            </div>

            {totalEnforcements === 0 ? (
              <div className="rounded-lg border border-slate-200/80 bg-slate-50/70 px-4 py-5 flex items-center gap-3 text-slate-600">
                <CheckCircle2 className="w-5 h-5 text-emerald-500 shrink-0" />
                <div>
                  <p className="text-xs font-semibold text-slate-800">
                    Şu anda engellenmiş veya hızı sınırlandırılmış IP yok
                  </p>
                  <p className="text-[11px] text-slate-500 mt-0.5">
                    Bir saldırı tespit edilip VerifierAgent onayladığında burada otomatik listelenir.
                  </p>
                </div>
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse">
                  <thead>
                    <tr className="border-b border-slate-200 text-[11px] font-semibold text-slate-500 uppercase tracking-wider">
                      <th className="py-2 pr-3">Hedef IP</th>
                      <th className="py-2 px-3">Uygulanan Kural</th>
                      <th className="py-2 pl-3 text-right">Kalan Süre (TTL)</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100 text-xs">
                    {activeBlockEntries.map(([ip, ttl]) => {
                      const remaining = formatRemainingSeconds(ttl);
                      const barPct = Math.min(100, Math.round((remaining / 30) * 100));
                      return (
                        <tr key={`block-${ip}`} className="hover:bg-slate-50/80">
                          <td className="py-2.5 pr-3 font-mono font-semibold text-slate-900">
                            {ip}
                          </td>
                          <td className="py-2.5 px-3">
                            <span className="inline-flex items-center px-2 py-0.5 rounded-md text-[11px] font-medium bg-rose-50 text-rose-700 border border-rose-200">
                              Gateway Engeli (deny)
                            </span>
                          </td>
                          <td className="py-2.5 pl-3 text-right tabular-nums font-medium text-slate-700">
                            <div className="inline-flex items-center gap-2 justify-end">
                              <div className="w-16 h-1.5 bg-slate-100 rounded-full overflow-hidden hidden sm:block">
                                <div
                                  className="h-full bg-rose-500 rounded-full transition-all"
                                  style={{ width: `${barPct}%` }}
                                />
                              </div>
                              <span className="inline-flex items-center gap-1">
                                <Clock className="w-3.5 h-3.5 text-slate-400" />
                                {remaining} sn
                              </span>
                            </div>
                          </td>
                        </tr>
                      );
                    })}
                    {activeLimitEntries.map(([ip, ttl]) => {
                      const remaining = formatRemainingSeconds(ttl);
                      const barPct = Math.min(100, Math.round((remaining / 30) * 100));
                      return (
                        <tr key={`limit-${ip}`} className="hover:bg-slate-50/80">
                          <td className="py-2.5 pr-3 font-mono font-semibold text-slate-900">
                            {ip}
                          </td>
                          <td className="py-2.5 px-3">
                            <span className="inline-flex items-center px-2 py-0.5 rounded-md text-[11px] font-medium bg-amber-50 text-amber-800 border border-amber-200">
                              Hız Sınırı (2 req/s)
                            </span>
                          </td>
                          <td className="py-2.5 pl-3 text-right tabular-nums font-medium text-slate-700">
                            <div className="inline-flex items-center gap-2 justify-end">
                              <div className="w-16 h-1.5 bg-slate-100 rounded-full overflow-hidden hidden sm:block">
                                <div
                                  className="h-full bg-amber-500 rounded-full transition-all"
                                  style={{ width: `${barPct}%` }}
                                />
                              </div>
                              <span className="inline-flex items-center gap-1">
                                <Clock className="w-3.5 h-3.5 text-slate-400" />
                                {remaining} sn
                              </span>
                            </div>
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

        {/* Right 4: Clean Scenario Simulator */}
        <div className="lg:col-span-4 bg-white border border-slate-200 rounded-xl p-5 shadow-sm space-y-4">
          <div className="flex items-start justify-between gap-2">
            <div>
              <h3 className="text-sm font-semibold text-slate-900">
                Saldırı & Trafik Simülatörü
              </h3>
              <p className="text-xs text-slate-500 mt-0.5">
                Gerçek araçları canlı ağa enjekte et
              </p>
            </div>
            <div className="inline-flex rounded-lg border border-slate-200 bg-slate-50 p-0.5 text-[11px] font-medium tabular-nums">
              {[8, 15, 24].map((d) => (
                <button
                  key={d}
                  type="button"
                  onClick={() => setSimDuration(d)}
                  className={`px-2 py-1 rounded-md transition-colors ${
                    simDuration === d
                      ? "bg-white text-indigo-700 shadow-sm border border-slate-200/80"
                      : "text-slate-500 hover:text-slate-800"
                  }`}
                >
                  {d}s
                </button>
              ))}
            </div>
          </div>

          {simFeedback && (
            <div
              className={`px-3 py-2 rounded-lg border text-xs ${
                simFeedback.ok
                  ? "bg-emerald-50 border-emerald-200 text-emerald-800"
                  : "bg-rose-50 border-rose-200 text-rose-800"
              }`}
            >
              {simFeedback.message}
            </div>
          )}

          <div className="space-y-3.5">
            {SCENARIO_GROUPS.map((grp) => (
              <div key={grp.category} className="space-y-1.5">
                <div className="flex items-center justify-between">
                  <span
                    className={`inline-block px-2 py-0.5 rounded text-[10px] font-semibold border uppercase tracking-wider ${grp.badgeClass}`}
                  >
                    {grp.category}
                  </span>
                </div>
                <div className="grid grid-cols-1 gap-1.5">
                  {grp.scenarios.map((sc) => {
                    const isBusy = runningScenario === sc.id;
                    return (
                      <button
                        key={sc.id}
                        type="button"
                        disabled={!isConnected || runningScenario !== null}
                        onClick={() => handleRun(sc.id)}
                        className="w-full text-left px-3 py-2 rounded-lg border border-slate-200 bg-white hover:bg-slate-50 hover:border-indigo-300 disabled:opacity-50 disabled:cursor-not-allowed transition-colors flex items-center justify-between gap-2 group"
                      >
                        <div className="min-w-0">
                          <div className="flex items-center gap-1.5 flex-wrap">
                            <span className="text-xs font-semibold text-slate-800 group-hover:text-indigo-700">
                              {sc.label}
                            </span>
                            <span className="px-1.5 py-0.2 rounded bg-slate-100 text-slate-600 text-[10px] font-mono">
                              {sc.tool}
                            </span>
                            {sc.isHoldOut && (
                              <span className="px-1.5 py-0.2 rounded bg-indigo-50 text-indigo-700 border border-indigo-200 text-[10px] font-medium">
                                Hold-Out
                              </span>
                            )}
                          </div>
                          <p className="text-[11px] text-slate-500 truncate mt-0.5">
                            {sc.description}
                          </p>
                        </div>
                        {isBusy ? (
                          <Loader2 className="w-3.5 h-3.5 text-indigo-600 animate-spin shrink-0" />
                        ) : (
                          <Play className="w-3.5 h-3.5 text-slate-400 group-hover:text-indigo-600 shrink-0" />
                        )}
                      </button>
                    );
                  })}
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Row 3: Recent Security Events Summary */}
      <div className="bg-white border border-slate-200 rounded-xl p-5 shadow-sm">
        <div className="flex items-center justify-between mb-3">
          <div>
            <h3 className="text-sm font-semibold text-slate-900">
              Son Tehdit ve Savunma Olayları
            </h3>
            <p className="text-xs text-slate-500">
              Sistemde son kaydedilen aksiyonlar ve tespit edilen tehditler
            </p>
          </div>
          <button
            type="button"
            onClick={() => onNavigateTab("forensics")}
            className="inline-flex items-center gap-1 text-xs font-semibold text-indigo-600 hover:text-indigo-800"
          >
            Tüm Döngüleri Gör
            <ArrowRight className="w-3.5 h-3.5" />
          </button>
        </div>

        {events.length === 0 && recentThreatCycles.length === 0 ? (
          <p className="text-xs text-slate-500 py-3">
            Henüz kayıtlı bir güvenlik olayı bulunmuyor. Simülatörden bir senaryo başlatarak canlı tespiti izleyebilirsiniz.
          </p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-slate-200 text-[11px] font-semibold text-slate-500 uppercase tracking-wider">
                  <th className="py-2 pr-3">Sınıf</th>
                  <th className="py-2 px-3">Hedef</th>
                  <th className="py-2 px-3">Karar / Eylem</th>
                  <th className="py-2 pl-3">Gerekçe / Kanıt</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {(events.length > 0
                  ? events.slice(-5).reverse().map((ev) => ({
                      key: ev.event_id,
                      threat: ev.threat_type,
                      target: ev.target,
                      action: ev.action_taken,
                      note: ev.reasoning,
                    }))
                  : recentThreatCycles.map((c) => ({
                      key: `cyc-${c.cycle_id}`,
                      threat: c.threat_type,
                      target: c.target_ip || "—",
                      action: c.candidate_action || "observe",
                      note: c.diagnostician_step?.summary || "Tehdit algılandı",
                    }))
                ).map((row) => {
                  const meta = getClassMeta(row.threat);
                  return (
                    <tr key={row.key} className="hover:bg-slate-50/80">
                      <td className="py-2.5 pr-3 whitespace-nowrap">
                        <span
                          className={`inline-flex items-center gap-1.5 px-2 py-0.5 rounded-md text-[11px] font-semibold border ${meta.pillBg} ${meta.pillText} ${meta.pillBorder}`}
                        >
                          <span className={`w-1.5 h-1.5 rounded-full ${meta.dotColor}`} />
                          {meta.shortLabel}
                        </span>
                      </td>
                      <td className="py-2.5 px-3 font-mono font-medium text-slate-800 whitespace-nowrap">
                        {row.target}
                      </td>
                      <td className="py-2.5 px-3 text-slate-700 whitespace-nowrap">
                        {ACTION_LABELS[row.action] || row.action}
                      </td>
                      <td className="py-2.5 pl-3 text-slate-500 max-w-md truncate">
                        {row.note}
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
