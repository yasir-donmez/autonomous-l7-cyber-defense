"use client";

import React from "react";
import {
  Shield,
  Server,
  Globe,
  Cpu,
  AlertTriangle,
  CheckCircle2,
  XCircle,
  Lock,
  ArrowRight,
  ArrowDown,
} from "lucide-react";
import type { TopologyState } from "../lib/types";

interface TopologyFlowProps {
  topology: TopologyState | null;
  isConnected: boolean;
}

interface ServiceCardProps {
  name: string;
  role: string;
  port: string;
  healthy: boolean;
  isConnected: boolean;
  badgeText?: string;
  icon: React.ComponentType<{ className?: string }>;
}

function ServiceCard({
  name,
  role,
  port,
  healthy,
  isConnected,
  badgeText,
  icon: Icon,
}: ServiceCardProps) {
  return (
    <div className="rounded-xl bg-white border border-slate-200 p-4 shadow-sm flex flex-col justify-between gap-2.5">
      <div className="flex items-start justify-between gap-2">
        <div className="flex items-center gap-2.5 min-w-0">
          <div className="p-2 rounded-lg bg-slate-50 border border-slate-200 text-slate-700 shrink-0">
            <Icon className="w-4 h-4" />
          </div>
          <div className="min-w-0">
            <div className="text-xs font-semibold text-slate-900 font-mono truncate">
              {name}
            </div>
            <div className="text-[11px] text-slate-500 leading-snug">{role}</div>
          </div>
        </div>

        <span
          className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[10px] font-semibold border shrink-0 ${
            !isConnected
              ? "bg-slate-100 text-slate-500 border-slate-200"
              : healthy
                ? "bg-emerald-50 text-emerald-700 border-emerald-200"
                : "bg-rose-50 text-rose-700 border-rose-200"
          }`}
        >
          {!isConnected ? (
            "Bilinmiyor"
          ) : healthy ? (
            <>
              <CheckCircle2 className="w-3 h-3" />
              Sağlıklı
            </>
          ) : (
            <>
              <XCircle className="w-3 h-3" />
              Çevrimdışı
            </>
          )}
        </span>
      </div>

      <div className="flex items-center justify-between pt-2 border-t border-slate-100 text-[11px]">
        <span className="font-mono text-slate-400">{port}</span>
        {badgeText && (
          <span className="px-2 py-0.5 rounded bg-indigo-50 text-indigo-700 border border-indigo-200 font-medium">
            {badgeText}
          </span>
        )}
      </div>
    </div>
  );
}

export default function TopologyFlow({ topology, isConnected }: TopologyFlowProps) {
  const services = topology?.services ?? {};
  const activeBlocks = topology?.active_blocks_count ?? 0;
  const activeLimits = topology?.active_rate_limits_count ?? 0;
  const redLines = topology?.red_line_rejections ?? [];

  const isAuthOk = services["auth-service"] === true;
  const isOrderOk = services["order-service"] === true;
  const isPaymentOk = services["payment-service"] === true;
  const isGatewayOk =
    services["gateway"] !== undefined
      ? services["gateway"] === true
      : isConnected && (isAuthOk || isOrderOk);

  return (
    <div className="space-y-5">
      {/* Architecture Diagram Card */}
      <div className="bg-white border border-slate-200 rounded-xl p-5 shadow-sm space-y-5">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-100 pb-4">
          <div>
            <h3 className="text-sm font-semibold text-slate-900 flex items-center gap-1.5 flex-wrap">
              <span>Docker</span>
              <code className="px-1.5 py-0.5 rounded bg-slate-100 text-indigo-700 font-mono text-xs">
                app-net
              </code>
              <span>Mikroservis ve Otonom Savunma Topolojisi</span>
            </h3>
            <p className="text-xs text-slate-500">
              6 izole konteyner: trafik üretimi, Katman 7 Ağ Geçidi, 3 FastAPI mikroservis ve CyberHybridNet savunma ajanı
            </p>
          </div>
          <span className="px-2.5 py-1 rounded-md bg-slate-100 border border-slate-200 text-[11px] font-mono text-slate-700">
            network: app-net
          </span>
        </div>

        <div className="rounded-xl bg-[#f8fafc] border border-slate-200/90 p-5">
          <div className="grid grid-cols-1 xl:grid-cols-11 gap-4 items-center">
            {/* Layer 1: Traffic & Simulation */}
            <div className="xl:col-span-3 space-y-3">
              <div className="text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                1. İstemci & Simülasyon Katmanı
              </div>
              <ServiceCard
                name="cyber-simulation"
                role="14 L7 Senaryo + Poisson Normal"
                port="5 Gerçek Araç + Python"
                healthy={isConnected}
                isConnected={isConnected}
                badgeText="X-Forwarded-For"
                icon={Globe}
              />
            </div>

            <div className="hidden xl:flex xl:col-span-1 justify-center text-slate-400">
              <ArrowRight className="w-5 h-5" />
            </div>
            <div className="flex xl:hidden justify-center text-slate-400">
              <ArrowDown className="w-4 h-4" />
            </div>

            {/* Layer 2: Ağ Geçidi + Defense Agent Control Loop */}
            <div className="xl:col-span-3 space-y-3">
              <div className="text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                2. API Geçidi & Otonom Kontrol
              </div>
              <ServiceCard
                name="ağ-geçidi (gateway)"
                role="Katman 7 Reverse Proxy (:80)"
                port="access.json.log"
                healthy={isGatewayOk}
                isConnected={isConnected}
                badgeText={
                  activeLimits > 0
                    ? `${activeBlocks} Engel · ${activeLimits} Sınır`
                    : `${activeBlocks} Engelli IP`
                }
                icon={Shield}
              />

              <div className="flex items-center justify-center gap-2 text-[11px] text-indigo-600 font-medium py-0.5">
                <span className="h-4 w-px bg-indigo-300" />
                <span>3s Log Okuma ⇅ Ağ Geçidi Kural Güncelleme</span>
                <span className="h-4 w-px bg-indigo-300" />
              </div>

              <div className="rounded-xl bg-indigo-50/70 border border-indigo-200 p-4 shadow-sm space-y-2">
                <div className="flex items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <div className="p-1.5 rounded-lg bg-white border border-indigo-200 text-indigo-600">
                      <Cpu className="w-4 h-4" />
                    </div>
                    <div>
                      <div className="text-xs font-semibold text-indigo-950 font-mono">
                        defense-agent
                      </div>
                      <div className="text-[11px] text-indigo-700">
                        CyberHybridNet + Guardrail
                      </div>
                    </div>
                  </div>
                  <span
                    className={`px-2 py-0.5 rounded-full text-[10px] font-semibold border ${
                      isConnected
                        ? "bg-emerald-50 text-emerald-700 border-emerald-200"
                        : "bg-slate-100 text-slate-500 border-slate-200"
                    }`}
                  >
                    {isConnected ? "Aktif" : "Kapalı"}
                  </span>
                </div>
                <div className="flex items-center justify-between text-[11px] text-indigo-700/90 pt-1.5 border-t border-indigo-200/70 font-mono">
                  <span>FastAPI :8000</span>
                  <span>8×3s = 24s Sekans</span>
                </div>
              </div>
            </div>

            <div className="hidden xl:flex xl:col-span-1 justify-center text-slate-400">
              <ArrowRight className="w-5 h-5" />
            </div>
            <div className="flex xl:hidden justify-center text-slate-400">
              <ArrowDown className="w-4 h-4" />
            </div>

            {/* Layer 3: Backend Microservices */}
            <div className="xl:col-span-3 space-y-3">
              <div className="text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                3. Korumalı Mikroservisler
              </div>
              <ServiceCard
                name="auth-service"
                role="JWT Kimlik Doğrulama (/auth)"
                port="FastAPI :8000"
                healthy={isAuthOk}
                isConnected={isConnected}
                badgeText="Allowlist Korumalı"
                icon={Lock}
              />
              <ServiceCard
                name="order-service"
                role="Sipariş & Export (/orders)"
                port="FastAPI :8000"
                healthy={isOrderOk}
                isConnected={isConnected}
                badgeText="Allowlist Korumalı"
                icon={Server}
              />
              <ServiceCard
                name="payment-service"
                role="Ödeme İşleme (/payment)"
                port="FastAPI :8000"
                healthy={isPaymentOk}
                isConnected={isConnected}
                badgeText="Allowlist Korumalı"
                icon={Server}
              />
            </div>
          </div>
        </div>
      </div>

      {/* Red-Line Audit Panel */}
      <div className="bg-white border border-slate-200 rounded-xl p-5 shadow-sm space-y-3">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2">
            <AlertTriangle className="w-4 h-4 text-amber-600" />
            <h3 className="text-sm font-semibold text-slate-900">
              Kırmızı Çizgi (Red-Line) Guardrail Denetim Günlüğü
            </h3>
          </div>
          <span className="text-xs text-slate-500 tabular-nums">{redLines.length} kayıt</span>
        </div>

        {redLines.length === 0 ? (
          <div className="rounded-lg bg-slate-50 border border-slate-200/80 px-4 py-3 text-xs text-slate-600">
            Şu ana kadar korumalı altyapı IP/servislerine (allowlist) yönelik engelleme girişimi veya kırmızı çizgi ihlali tespit edilmedi.
          </div>
        ) : (
          <div className="space-y-2">
            {redLines.map((rl, idx) => (
              <div
                key={`${rl.timestamp}-${idx}`}
                className="rounded-lg bg-amber-50/80 border border-amber-200 px-3.5 py-2.5 text-xs flex flex-wrap items-center justify-between gap-2"
              >
                <div className="flex items-center gap-2">
                  <span className="px-1.5 py-0.5 rounded bg-amber-100 text-amber-900 font-semibold text-[10px]">
                    VETOED
                  </span>
                  <span className="font-mono font-semibold text-slate-900">{rl.target}</span>
                  <span className="text-slate-600">({rl.action})</span>
                </div>
                <span className="text-amber-900">{rl.reason}</span>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
