"use client";

import React, { useState } from "react";
import { ChevronDown, ChevronRight, AlertTriangle } from "lucide-react";
import { ACTION_LABELS, getClassMeta, type CycleRecord, type AgentStepDetail } from "../lib/types";

interface ForensicsTabProps {
  cycles: CycleRecord[];
  totalCyclesCount: number;
}

type FilterMode = "all" | "threats" | "red_line";

const STEP_STATUS_STYLE: Record<string, string> = {
  NORMAL: "bg-slate-100 text-slate-700 border-slate-200",
  ALERT: "bg-rose-50 text-rose-700 border-rose-200",
  WARN: "bg-amber-50 text-amber-800 border-amber-200",
  SUCCESS: "bg-emerald-50 text-emerald-700 border-emerald-200",
};

export default function ForensicsTab({ cycles, totalCyclesCount }: ForensicsTabProps) {
  const [filter, setFilter] = useState<FilterMode>("all");
  const [expandedId, setExpandedId] = useState<number | null>(null);

  const filtered = cycles.filter((c) => {
    if (filter === "threats") return c.threat_detected;
    if (filter === "red_line") return Boolean(c.red_line_triggered);
    return true;
  });

  const renderStepCard = (title: string, step?: AgentStepDetail) => {
    if (!step) return null;
    const badgeStyle = STEP_STATUS_STYLE[step.status] || STEP_STATUS_STYLE.NORMAL;
    return (
      <div className="rounded-lg bg-white border border-slate-200 p-3 space-y-1.5">
        <div className="flex items-center justify-between gap-2">
          <span className="text-[11px] font-semibold text-slate-800 uppercase tracking-wide">
            {title}
          </span>
          <div className="flex items-center gap-1.5">
            <span className="text-[10px] text-slate-400 tabular-nums">
              {step.duration_ms.toFixed(1)} ms
            </span>
            <span className={`px-1.5 py-0.5 rounded text-[10px] font-semibold border ${badgeStyle}`}>
              {step.status}
            </span>
          </div>
        </div>
        <p className="text-xs font-medium text-slate-800">{step.summary}</p>
        {step.thought && <p className="text-[11px] text-slate-500 leading-relaxed">{step.thought}</p>}
      </div>
    );
  };

  return (
    <div className="bg-white border border-slate-200 rounded-xl p-5 shadow-sm space-y-4">
      {/* Header & Filter Bar */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h3 className="text-sm font-semibold text-slate-900">
            Otonom Karar Döngüsü ve Adli Kayıt Geçmişi
          </h3>
          <p className="text-xs text-slate-500 tabular-nums">
            Toplam işlenen döngü: {totalCyclesCount} · Gösterilen: {filtered.length}
          </p>
        </div>

        <div className="inline-flex rounded-lg border border-slate-200 bg-slate-50 p-0.5 text-xs font-medium">
          {[
            { key: "all" as const, label: "Tümü" },
            { key: "threats" as const, label: "Sadece Tehditler" },
            { key: "red_line" as const, label: "Kırmızı Çizgi / Veto" },
          ].map((opt) => (
            <button
              key={opt.key}
              type="button"
              onClick={() => setFilter(opt.key)}
              className={`px-3 py-1 rounded-md transition-colors ${
                filter === opt.key
                  ? "bg-white text-indigo-700 shadow-sm border border-slate-200/80"
                  : "text-slate-600 hover:text-slate-900"
              }`}
            >
              {opt.label}
            </button>
          ))}
        </div>
      </div>

      {filtered.length === 0 ? (
        <div className="rounded-lg border border-dashed border-slate-200 bg-slate-50/70 p-8 text-center text-xs text-slate-500">
          Seçili filtreye uygun döngü kaydı bulunmuyor.
        </div>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-slate-200 text-[11px] font-semibold text-slate-500 uppercase tracking-wider">
                <th className="py-2.5 pr-2 w-8" />
                <th className="py-2.5 px-2">Döngü</th>
                <th className="py-2.5 px-2">Saat</th>
                <th className="py-2.5 px-2">Sınıf</th>
                <th className="py-2.5 px-2">Güven</th>
                <th className="py-2.5 px-2">Hedef IP</th>
                <th className="py-2.5 px-2">Eylem</th>
                <th className="py-2.5 pl-2 text-right">Süre</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {filtered.map((cycle) => {
                const isOpen = expandedId === cycle.cycle_id;
                const meta = getClassMeta(cycle.threat_type);
                const winnerProb = cycle.class_probabilities?.[cycle.threat_type];
                const confPct =
                  winnerProb !== undefined ? `${Math.round(winnerProb * 100)}%` : "—";

                return (
                  <React.Fragment key={cycle.cycle_id}>
                    <tr
                      onClick={() => setExpandedId(isOpen ? null : cycle.cycle_id)}
                      className={`cursor-pointer transition-colors ${
                        isOpen ? "bg-indigo-50/40" : "hover:bg-slate-50"
                      }`}
                    >
                      <td className="py-2.5 pr-2 text-slate-400">
                        {isOpen ? (
                          <ChevronDown className="w-4 h-4 text-indigo-600" />
                        ) : (
                          <ChevronRight className="w-4 h-4" />
                        )}
                      </td>
                      <td className="py-2.5 px-2 font-mono font-semibold text-slate-700 tabular-nums">
                        #{cycle.cycle_id}
                      </td>
                      <td className="py-2.5 px-2 text-slate-500 tabular-nums whitespace-nowrap">
                        {cycle.formatted_time}
                      </td>
                      <td className="py-2.5 px-2 whitespace-nowrap">
                        <span
                          className={`inline-flex items-center gap-1.5 px-2 py-0.5 rounded-md text-[11px] font-semibold border ${meta.pillBg} ${meta.pillText} ${meta.pillBorder}`}
                        >
                          <span className={`w-1.5 h-1.5 rounded-full ${meta.dotColor}`} />
                          {meta.shortLabel}
                        </span>
                      </td>
                      <td className="py-2.5 px-2 font-medium text-slate-700 tabular-nums">
                        {confPct}
                      </td>
                      <td className="py-2.5 px-2 font-mono text-slate-800 whitespace-nowrap">
                        {cycle.target_ip || "—"}
                      </td>
                      <td className="py-2.5 px-2 text-slate-700 whitespace-nowrap">
                        <div className="flex items-center gap-1.5">
                          <span>{ACTION_LABELS[cycle.candidate_action || "observe"] || cycle.candidate_action}</span>
                          {cycle.red_line_triggered && (
                            <span className="px-1.5 py-0.5 rounded bg-amber-50 border border-amber-200 text-amber-800 text-[10px] font-semibold">
                              VETO
                            </span>
                          )}
                        </div>
                      </td>
                      <td className="py-2.5 pl-2 text-right tabular-nums text-slate-500">
                        {cycle.total_duration_ms.toFixed(1)} ms
                      </td>
                    </tr>

                    {isOpen && (
                      <tr className="bg-slate-50/90">
                        <td colSpan={8} className="p-4 border-t border-slate-200">
                          {cycle.red_line_triggered && cycle.red_line_reason && (
                            <div className="mb-3 px-3 py-2 rounded-lg bg-amber-50 border border-amber-200 text-amber-900 flex items-center gap-2 text-xs">
                              <AlertTriangle className="w-4 h-4 text-amber-600 shrink-0" />
                              <span>
                                <strong>Kırmızı Çizgi Engeli:</strong> {cycle.red_line_reason}
                              </span>
                            </div>
                          )}
                          <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-3">
                            {renderStepCard("1. Gözlem (Observer)", cycle.observer_step)}
                            {renderStepCard("2. DL Analist (CyberHybridNet)", cycle.diagnostician_step)}
                            {renderStepCard("3. Güvenlik Denetçisi", cycle.responder_step)}
                            {renderStepCard("4. Ağ Geçidi Uygulayıcı", cycle.executor_step)}
                          </div>
                        </td>
                      </tr>
                    )}
                  </React.Fragment>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
