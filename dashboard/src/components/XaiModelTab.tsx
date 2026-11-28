"use client";

import React, { useState } from "react";
import { BrainCircuit, ShieldCheck, AlertTriangle } from "lucide-react";
import {
  CANONICAL_CLASSES,
  ACTION_LABELS,
  getClassMeta,
  type CycleRecord,
} from "../lib/types";

interface XaiModelTabProps {
  cycles: CycleRecord[];
}

const FEATURE_DISPLAY: Array<{
  key: string;
  label: string;
  format: (v: number) => string;
}> = [
  { key: "req_rate", label: "İstek Hızı (req/s)", format: (v) => v.toFixed(2) },
  { key: "peak_5s", label: "5s Azami İstek", format: (v) => String(Math.round(v)) },
  { key: "status_2xx_ratio", label: "HTTP 2xx Oranı", format: (v) => `%${Math.round(v * 100)}` },
  { key: "status_401_ratio", label: "HTTP 401 Oranı", format: (v) => `%${Math.round(v * 100)}` },
  { key: "status_404_ratio", label: "HTTP 404 Oranı", format: (v) => `%${Math.round(v * 100)}` },
  { key: "status_408_ratio", label: "HTTP 408 Timeout", format: (v) => `%${Math.round(v * 100)}` },
  { key: "beacon_score", label: "C2 Beacon Skoru", format: (v) => v.toFixed(3) },
  { key: "cv", label: "Zamanlama CV (24s)", format: (v) => v.toFixed(3) },
  { key: "avg_bytes_sent", label: "Ort. Yanıt (Bayt)", format: (v) => `${Math.round(v)} B` },
  { key: "global_ip_share", label: "Küresel Trafik Payı", format: (v) => `%${Math.round(v * 100)}` },
  { key: "uri_entropy_avg", label: "URI Entropisi (H)", format: (v) => v.toFixed(2) },
  { key: "sqli_score_max", label: "SQLi İmza Skoru", format: (v) => v.toFixed(2) },
];

export default function XaiModelTab({ cycles }: XaiModelTabProps) {
  const [inspectMode, setInspectMode] = useState<"latest" | "last_threat">("latest");

  const latestCycle = cycles[0] ?? null;
  const latestThreatCycle = cycles.find((c) => c.threat_detected) ?? null;
  const activeCycle =
    inspectMode === "last_threat" && latestThreatCycle ? latestThreatCycle : latestCycle;

  const probs = activeCycle?.class_probabilities ?? {};
  const attn = activeCycle?.attention_weights ?? [];
  const peakStep = activeCycle?.attention_peak_step ?? 1;
  const keyFeatures = activeCycle?.key_features ?? {};
  const guardrails = activeCycle?.guardrail_checks ?? {};
  const diagDetails = (activeCycle?.diagnostician_step?.details ?? {}) as Record<string, unknown>;
  const responderDetails = (activeCycle?.responder_step?.details ?? {}) as Record<string, unknown>;
  const verdict = String(responderDetails.verdict ?? (activeCycle ? "APPROVED" : "—"));
  const approvedAction = String(
    responderDetails.approved_action ?? activeCycle?.candidate_action ?? "observe"
  );
  const serviceImpact = String(responderDetails.service_impact ?? "—");

  const activeMeta = activeCycle ? getClassMeta(activeCycle.threat_type) : null;
  const winnerConf = Number(
    diagDetails.confidence ?? (activeCycle ? probs[activeCycle.threat_type] : 0) ?? 0
  );
  const confPct = (winnerConf * 100).toFixed(1).replace(".", ",");
  const peakWeight =
    attn.length >= peakStep
      ? (Number(attn[peakStep - 1]) * 100).toFixed(1).replace(".", ",")
      : null;
  const extraThreats = Math.max(0, Number(diagDetails.detected_threats_count ?? 0) - 1);
  const forensicEvidence =
    typeof diagDetails.forensic_evidence === "string" ? diagDetails.forensic_evidence : "";
  const evidenceChips = forensicEvidence
    ? forensicEvidence
        .split(",")
        .map((s) => s.trim())
        .filter(Boolean)
    : [];

  return (
    <div className="space-y-6">
      {/* SECTION 1: LIVE CYBERHYBRIDNET EXPLAINABILITY */}
      <section className="bg-white border border-slate-200 rounded-xl p-5 shadow-sm space-y-5">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-100 pb-4">
          <div className="flex items-center gap-2.5">
            <div className="p-2 rounded-lg bg-indigo-50 border border-indigo-200 text-indigo-600">
              <BrainCircuit className="w-4 h-4" />
            </div>
            <div>
              <h3 className="text-sm font-semibold text-slate-900">
                Canlı CyberHybridNet Karar Açıklaması (XAI)
              </h3>
              <p className="text-xs text-slate-500">
                6 sınıflı softmax dağılımı, 8 × 3s Additive Temporal Attention ağırlıkları ve VerifierAgent denetimi
              </p>
            </div>
          </div>

          <div className="inline-flex rounded-lg border border-slate-200 bg-slate-50 p-0.5 text-xs font-medium">
            <button
              type="button"
              onClick={() => setInspectMode("latest")}
              className={`px-3 py-1 rounded-md transition-colors ${
                inspectMode === "latest"
                  ? "bg-white text-indigo-700 shadow-sm border border-slate-200/80"
                  : "text-slate-600 hover:text-slate-900"
              }`}
            >
              Son Döngü
            </button>
            <button
              type="button"
              disabled={!latestThreatCycle}
              onClick={() => setInspectMode("last_threat")}
              className={`px-3 py-1 rounded-md transition-colors disabled:opacity-40 disabled:cursor-not-allowed ${
                inspectMode === "last_threat"
                  ? "bg-white text-rose-700 shadow-sm border border-slate-200/80"
                  : "text-slate-600 hover:text-slate-900"
              }`}
            >
              Son Tehdit Döngüsü
            </button>
          </div>
        </div>

        {!activeCycle ? (
          <div className="rounded-lg border border-dashed border-slate-200 bg-slate-50/70 p-8 text-center text-xs text-slate-500">
            Canlı XAI verisi bekleniyor. Savunma ajanı ilk 3 saniyelik döngüyü tamamladığında burada görüntülenecektir.
          </div>
        ) : (
          <>
            {/* Structured Chip Summary Strip */}
            <div className="rounded-lg bg-slate-50 border border-slate-200/80 px-4 py-3 space-y-2.5 text-xs">
              <div className="flex flex-wrap items-center gap-2">
                <span className="inline-flex items-center px-2.5 py-1 rounded-md bg-white border border-slate-200 font-mono font-semibold text-slate-600 tabular-nums">
                  Döngü #{activeCycle.cycle_id} · {activeCycle.formatted_time}
                </span>

                {activeMeta && (
                  <span
                    className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md font-semibold border ${activeMeta.pillBg} ${activeMeta.pillText} ${activeMeta.pillBorder}`}
                  >
                    <span className={`w-1.5 h-1.5 rounded-full ${activeMeta.dotColor}`} />
                    {activeMeta.shortLabel}
                  </span>
                )}

                <span
                  className={`inline-flex items-center px-2.5 py-1 rounded-md font-semibold border tabular-nums ${
                    !activeCycle.threat_detected || winnerConf >= 0.82
                      ? "bg-emerald-50 text-emerald-700 border-emerald-200"
                      : winnerConf >= 0.65
                        ? "bg-amber-50 text-amber-800 border-amber-200"
                        : "bg-slate-100 text-slate-700 border-slate-200"
                  }`}
                >
                  Güven: %{confPct}
                </span>

                <span className="inline-flex items-center px-2.5 py-1 rounded-md bg-indigo-50 text-indigo-700 border border-indigo-200 font-medium tabular-nums">
                  Dikkat Zirvesi: T{peakStep} ({peakStep}. Adım{peakWeight ? ` · %${peakWeight}` : ""})
                </span>

                {activeCycle.target_ip ? (
                  <span className="inline-flex items-center px-2.5 py-1 rounded-md bg-rose-50 text-rose-800 border border-rose-200 font-mono font-semibold">
                    Hedef: {activeCycle.target_ip}
                  </span>
                ) : (
                  <span className="inline-flex items-center px-2.5 py-1 rounded-md bg-emerald-50 text-emerald-700 border border-emerald-200 font-medium">
                    Tüm Aktif IP&apos;ler Meşru
                  </span>
                )}

                {extraThreats > 0 && (
                  <span className="inline-flex items-center px-2.5 py-1 rounded-md bg-amber-50 text-amber-800 border border-amber-200 font-semibold tabular-nums">
                    +{extraThreats} ek tehdit
                  </span>
                )}

                <span className="inline-flex items-center px-2.5 py-1 rounded-md bg-white text-slate-700 border border-slate-200 font-medium">
                  Karar: {ACTION_LABELS[approvedAction] || approvedAction}
                </span>
              </div>

              {activeCycle.threat_detected && evidenceChips.length > 0 && (
                <div className="flex flex-wrap items-center gap-1.5 pt-2 border-t border-slate-200/70">
                  <span className="text-[11px] font-semibold text-slate-500 mr-0.5">Kanıt:</span>
                  {evidenceChips.map((ev, idx) => (
                    <span
                      key={idx}
                      className="inline-flex items-center px-2 py-0.5 rounded bg-white border border-slate-200 text-[11px] text-slate-700 font-medium tabular-nums"
                    >
                      {ev}
                    </span>
                  ))}
                </div>
              )}
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
              {/* Left 6: Class Probabilities + Temporal Attention */}
              <div className="lg:col-span-6 space-y-5">
                {/* 6 Class Softmax Bars */}
                <div className="rounded-lg border border-slate-200 p-4 space-y-3">
                  <div className="flex items-center justify-between">
                    <h4 className="text-xs font-semibold text-slate-800 uppercase tracking-wider">
                      6 Kanonik Sınıf Olasılıkları
                    </h4>
                    <span className="text-[11px] text-slate-400 tabular-nums">
                      Gecikme: {(activeCycle.inference_latency_ms ?? 0).toFixed(2)} ms
                    </span>
                  </div>
                  <div className="space-y-2.5">
                    {CANONICAL_CLASSES.map((clsName) => {
                      const val = Number(probs[clsName] ?? 0);
                      const pct = Math.max(0, Math.min(100, val * 100));
                      const meta = getClassMeta(clsName);
                      const isWinner = activeCycle.threat_type === clsName;

                      return (
                        <div key={clsName} className="space-y-1">
                          <div className="flex items-center justify-between text-xs">
                            <span
                              className={`font-medium ${
                                isWinner ? "text-slate-900 font-semibold" : "text-slate-600"
                              }`}
                            >
                              {meta.shortLabel}{" "}
                              <span className="text-[11px] text-slate-400 font-normal">
                                ({meta.label})
                              </span>
                            </span>
                            <span
                              className={`tabular-nums ${
                                isWinner ? "font-semibold text-slate-900" : "text-slate-500"
                              }`}
                            >
                              %{pct.toFixed(1)}
                            </span>
                          </div>
                          <div className="h-2 w-full rounded-full bg-slate-100 overflow-hidden">
                            <div
                              className={`h-full rounded-full transition-all duration-300 ${
                                isWinner ? meta.barColor : "bg-slate-300"
                              }`}
                              style={{ width: `${pct}%` }}
                            />
                          </div>
                        </div>
                      );
                    })}
                  </div>
                </div>

                {/* 8x3s Temporal Attention Chart */}
                <div className="rounded-lg border border-slate-200 p-4 space-y-3">
                  <div className="flex items-center justify-between">
                    <h4 className="text-xs font-semibold text-slate-800 uppercase tracking-wider">
                      Zamansal Dikkat (8 × 3s = 24s Sekans)
                    </h4>
                    <span className="text-[11px] font-medium text-indigo-700 bg-indigo-50 border border-indigo-200 px-2 py-0.5 rounded">
                      Zirve: Adım {peakStep}
                    </span>
                  </div>

                  <div className="grid grid-cols-8 gap-2 items-end h-32 pt-4 px-1">
                    {(attn.length === 8 ? attn : Array(8).fill(0.125)).map((w, idx) => {
                      const pct = Math.round(Number(w) * 100);
                      const maxW = Math.max(0.15, ...attn.map(Number));
                      const barHeight = Math.max(12, Math.round((Number(w) / maxW) * 100));
                      const isPeak = idx + 1 === peakStep;

                      return (
                        <div key={idx} className="flex flex-col items-center gap-1 h-full justify-end">
                          <span className="text-[10px] font-medium text-slate-500 tabular-nums">
                            %{pct}
                          </span>
                          <div className="w-full bg-slate-100 rounded-t-md h-20 flex items-end overflow-hidden">
                            <div
                              className={`w-full rounded-t-md transition-all duration-300 ${
                                isPeak ? "bg-indigo-600" : "bg-indigo-300"
                              }`}
                              style={{ height: `${barHeight}%` }}
                            />
                          </div>
                          <span
                            className={`text-[10px] tabular-nums ${
                              isPeak ? "font-semibold text-indigo-700" : "text-slate-400"
                            }`}
                          >
                            T{idx + 1}
                          </span>
                        </div>
                      );
                    })}
                  </div>
                </div>
              </div>

              {/* Right 6: Live Key Features + Guardrail Audit */}
              <div className="lg:col-span-6 space-y-5">
                <div className="rounded-lg border border-slate-200 p-4 space-y-3">
                  <h4 className="text-xs font-semibold text-slate-800 uppercase tracking-wider">
                    Son Adım Kritik L7 Öznitelikleri
                  </h4>
                  <div className="grid grid-cols-2 sm:grid-cols-3 gap-2.5">
                    {FEATURE_DISPLAY.map((f) => {
                      const rawVal = Number(keyFeatures[f.key] ?? 0);
                      return (
                        <div
                          key={f.key}
                          className="rounded-lg bg-slate-50 border border-slate-200/70 px-3 py-2"
                        >
                          <div className="text-[10px] text-slate-500 truncate">{f.label}</div>
                          <div className="text-sm font-semibold text-slate-900 tabular-nums mt-0.5">
                            {f.format(rawVal)}
                          </div>
                        </div>
                      );
                    })}
                  </div>
                </div>

                {/* Guardrail Audit Card */}
                <div className="rounded-lg border border-slate-200 p-4 space-y-3">
                  <div className="flex items-center justify-between">
                    <div className="flex items-center gap-2">
                      {activeCycle.red_line_triggered ? (
                        <AlertTriangle className="w-4 h-4 text-amber-600" />
                      ) : (
                        <ShieldCheck className="w-4 h-4 text-emerald-600" />
                      )}
                      <h4 className="text-xs font-semibold text-slate-800 uppercase tracking-wider">
                        VerifierAgent Guardrail Denetimi
                      </h4>
                    </div>
                    <span
                      className={`px-2 py-0.5 rounded text-[11px] font-semibold border ${
                        verdict === "VETOED"
                          ? "bg-amber-50 text-amber-800 border-amber-200"
                          : verdict === "DOWNGRADED"
                            ? "bg-sky-50 text-sky-700 border-sky-200"
                            : "bg-emerald-50 text-emerald-700 border-emerald-200"
                      }`}
                    >
                      {verdict}
                    </span>
                  </div>

                  <div className="grid grid-cols-2 gap-2.5 text-xs">
                    <div className="rounded-md bg-slate-50 px-3 py-2 border border-slate-200/70">
                      <span className="text-[11px] text-slate-400 block">Onaylanan Eylem</span>
                      <span className="font-semibold text-slate-800">
                        {ACTION_LABELS[approvedAction] || approvedAction}
                      </span>
                    </div>
                    <div className="rounded-md bg-slate-50 px-3 py-2 border border-slate-200/70">
                      <span className="text-[11px] text-slate-400 block">Servis Etkisi</span>
                      <span className="font-semibold text-slate-800">{serviceImpact}</span>
                    </div>
                  </div>

                  <div className="rounded-lg bg-slate-50 border border-slate-200/80 px-3 py-2 text-xs text-slate-600 leading-relaxed">
                    {activeCycle.responder_step?.thought}
                  </div>

                  {Object.keys(guardrails).length > 0 && (
                    <div className="flex flex-wrap gap-1.5 pt-1">
                      {Object.entries(guardrails)
                        .filter(([chk]) => chk !== "status")
                        .map(([chk, val]) => {
                        if (chk === "allowlist" && val && typeof val === "object") {
                          const obj = val as Record<string, unknown>;
                          const ok = obj.passed === true;
                          return (
                            <span
                              key={chk}
                              className={`px-2 py-0.5 rounded text-[11px] font-medium border ${
                                ok
                                  ? "bg-emerald-50 text-emerald-700 border-emerald-200"
                                  : "bg-rose-50 text-rose-700 border-rose-200"
                              }`}
                            >
                              Allowlist: {ok ? "Güvenli" : "Korumalı Altyapı (VETO)"}
                            </span>
                          );
                        }
                        if (chk === "confidence_gate" && val && typeof val === "object") {
                          const obj = val as Record<string, unknown>;
                          const gateVerdict = String(obj.verdict ?? "APPROVED");
                          const pct = Math.round(Number(obj.confidence ?? 0) * 100);
                          const tier = String(obj.tier ?? "");
                          const badgeCls =
                            gateVerdict === "VETOED"
                              ? "bg-amber-50 text-amber-800 border-amber-200"
                              : gateVerdict === "DOWNGRADED"
                                ? "bg-sky-50 text-sky-700 border-sky-200"
                                : "bg-emerald-50 text-emerald-700 border-emerald-200";
                          return (
                            <span
                              key={chk}
                              className={`px-2 py-0.5 rounded text-[11px] font-medium border ${badgeCls}`}
                            >
                              Güven Kapısı: %{pct} ({tier ? `${tier} · ` : ""}{gateVerdict})
                            </span>
                          );
                        }
                        if (val && typeof val === "object") {
                          const summaryText = Object.entries(val as Record<string, unknown>)
                            .map(([k, v]) => `${k}=${String(v)}`)
                            .join(", ");
                          return (
                            <span
                              key={chk}
                              className="px-2 py-0.5 rounded text-[11px] font-medium border bg-slate-100 text-slate-700 border-slate-200"
                            >
                              {chk}: {summaryText}
                            </span>
                          );
                        }
                        return (
                          <span
                            key={chk}
                            className={`px-2 py-0.5 rounded text-[11px] font-medium border ${
                              val === true
                                ? "bg-emerald-50 text-emerald-700 border-emerald-200"
                                : val === false
                                  ? "bg-rose-50 text-rose-700 border-rose-200"
                                  : "bg-slate-100 text-slate-700 border-slate-200"
                            }`}
                          >
                            {chk}: {String(val)}
                          </span>
                        );
                      })}
                    </div>
                  )}
                </div>
              </div>
            </div>
          </>
        )}
      </section>
    </div>
  );
}
