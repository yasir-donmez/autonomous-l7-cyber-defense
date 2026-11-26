"use client";

import React, { useState } from "react";
import { Activity } from "lucide-react";
import type { WindowStats } from "../lib/types";

interface TrafficChartProps {
  history: WindowStats[];
}

export default function TrafficChart({ history }: TrafficChartProps) {
  const [hoverIdx, setHoverIdx] = useState<number | null>(null);

  const points = history.slice(-60);
  const width = 720;
  const height = 220;
  const padLeft = 44;
  const padRight = 16;
  const padTop = 18;
  const padBottom = 26;
  const plotW = width - padLeft - padRight;
  const plotH = height - padTop - padBottom;

  const maxRps = Math.max(10, ...points.map((p) => p.req_per_sec || 0)) * 1.15;

  const getX = (idx: number) => {
    if (points.length <= 1) return padLeft + plotW / 2;
    return padLeft + (idx / (points.length - 1)) * plotW;
  };

  const getY = (rps: number) => {
    const clamped = Math.max(0, Math.min(rps, maxRps));
    return padTop + plotH - (clamped / maxRps) * plotH;
  };

  const getErrY = (errRate: number) => {
    const pct = Math.max(0, Math.min(errRate * 100, 100));
    return padTop + plotH - (pct / 100) * plotH;
  };

  const rpsCoords = points.map((p, idx) => `${getX(idx).toFixed(1)},${getY(p.req_per_sec || 0).toFixed(1)}`);
  const errCoords = points.map((p, idx) => `${getX(idx).toFixed(1)},${getErrY(p.error_rate || 0).toFixed(1)}`);

  const areaPath =
    points.length > 1
      ? `M ${getX(0).toFixed(1)},${(padTop + plotH).toFixed(1)} L ${rpsCoords.join(" L ")} L ${getX(
          points.length - 1
        ).toFixed(1)},${(padTop + plotH).toFixed(1)} Z`
      : "";

  const rpsPath = points.length > 1 ? `M ${rpsCoords.join(" L ")}` : "";
  const errPath = points.length > 1 ? `M ${errCoords.join(" L ")}` : "";

  const gridTicks = [0, 0.25, 0.5, 0.75, 1];
  const hovered = hoverIdx !== null && points[hoverIdx] ? points[hoverIdx] : null;

  return (
    <div className="bg-white border border-slate-200 rounded-xl p-5 shadow-sm">
      <div className="flex flex-wrap items-center justify-between gap-2 mb-4">
        <div>
          <h3 className="text-sm font-semibold text-slate-900">
            Canlı L7 Trafik & Hata Dalga Grafiği
          </h3>
          <p className="text-xs text-slate-500">
            Son {points.length} gözlem penceresi (3 saniyelik aralıklar)
          </p>
        </div>

        <div className="flex items-center gap-4 text-xs text-slate-600">
          <span className="inline-flex items-center gap-1.5">
            <span className="w-3 h-0.5 bg-indigo-600 rounded-full" />
            Hız (req/s)
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="w-3 h-0.5 bg-rose-500 border-b border-dashed border-rose-500" />
            Hata Oranı (%)
          </span>
        </div>
      </div>

      {points.length === 0 ? (
        <div className="h-[220px] rounded-lg border border-dashed border-slate-200 bg-slate-50/70 flex flex-col items-center justify-center text-slate-400">
          <Activity className="w-6 h-6 mb-2 text-slate-300" />
          <p className="text-xs font-medium text-slate-500">
            Henüz telemetri penceresi alınmadı
          </p>
          <p className="text-[11px] text-slate-400 mt-0.5">
            Savunma ajanı çalıştığında grafik otomatik güncellenir.
          </p>
        </div>
      ) : (
        <div className="relative">
          <svg
            viewBox={`0 0 ${width} ${height}`}
            className="w-full h-56 overflow-visible select-none"
            onMouseLeave={() => setHoverIdx(null)}
          >
            <defs>
              <linearGradient id="rpsAreaGrad" x1="0" y1="0" x2="0" y2="1">
                <stop offset="0%" stopColor="#4f46e5" stopOpacity="0.18" />
                <stop offset="100%" stopColor="#4f46e5" stopOpacity="0.01" />
              </linearGradient>
            </defs>

            {/* Horizontal Gridlines & Y labels */}
            {gridTicks.map((t) => {
              const yPos = padTop + plotH * (1 - t);
              const val = Math.round(maxRps * t);
              return (
                <g key={t}>
                  <line
                    x1={padLeft}
                    y1={yPos}
                    x2={width - padRight}
                    y2={yPos}
                    stroke="#e2e8f0"
                    strokeWidth="1"
                  />
                  <text
                    x={padLeft - 8}
                    y={yPos + 4}
                    textAnchor="end"
                    className="fill-slate-400 text-[10px] tabular-nums"
                  >
                    {val}
                  </text>
                </g>
              );
            })}

            {/* Area & Lines */}
            {areaPath && <path d={areaPath} fill="url(#rpsAreaGrad)" />}
            {errPath && (
              <path
                d={errPath}
                fill="none"
                stroke="#f43f5e"
                strokeWidth="1.75"
                strokeDasharray="4 3"
              />
            )}
            {rpsPath && (
              <path
                d={rpsPath}
                fill="none"
                stroke="#4f46e5"
                strokeWidth="2.25"
                strokeLinejoin="round"
                strokeLinecap="round"
              />
            )}

            {/* Hover crosshair & interactive columns */}
            {hoverIdx !== null && points[hoverIdx] && (
              <>
                <line
                  x1={getX(hoverIdx)}
                  y1={padTop}
                  x2={getX(hoverIdx)}
                  y2={padTop + plotH}
                  stroke="#94a3b8"
                  strokeWidth="1"
                  strokeDasharray="3 3"
                />
                <circle
                  cx={getX(hoverIdx)}
                  cy={getY(points[hoverIdx].req_per_sec || 0)}
                  r="4"
                  fill="#4f46e5"
                  stroke="#ffffff"
                  strokeWidth="2"
                />
              </>
            )}

            {points.map((p, idx) => {
              const colW = points.length > 1 ? plotW / points.length : plotW;
              return (
                <rect
                  key={`${p.timestamp}-${idx}`}
                  x={getX(idx) - colW / 2}
                  y={padTop}
                  width={Math.max(colW, 6)}
                  height={plotH}
                  fill="transparent"
                  onMouseEnter={() => setHoverIdx(idx)}
                />
              );
            })}

            {/* X axis start / end time */}
            <text
              x={padLeft}
              y={height - 6}
              textAnchor="start"
              className="fill-slate-400 text-[10px] tabular-nums"
            >
              {points[0]?.window_start || "Başlangıç"}
            </text>
            <text
              x={width - padRight}
              y={height - 6}
              textAnchor="end"
              className="fill-slate-400 text-[10px] tabular-nums"
            >
              {points[points.length - 1]?.window_start || "Güncel"}
            </text>
          </svg>

          {hovered && (
            <div className="mt-2 px-3 py-2 rounded-lg bg-slate-50 border border-slate-200 flex flex-wrap items-center justify-between gap-3 text-xs tabular-nums">
              <span className="font-semibold text-slate-700">
                Pencere: {hovered.window_start || new Date(hovered.timestamp * 1000).toLocaleTimeString("tr-TR")}
              </span>
              <div className="flex flex-wrap items-center gap-4">
                <span className="text-indigo-700 font-medium">
                  Hız: {hovered.req_per_sec.toFixed(1)} req/s
                </span>
                <span className="text-slate-600">İstek: {hovered.total_requests}</span>
                <span className="text-slate-600">Tekil IP: {hovered.unique_ips}</span>
                <span className="text-rose-700 font-medium">
                  Hata: %{Math.round((hovered.error_rate || 0) * 100)}
                </span>
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
