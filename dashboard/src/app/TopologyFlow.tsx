"use client";

import React, { useState } from "react";
import { 
  Shield, 
  Server, 
  CheckCircle2, 
  XCircle, 
  ArrowRight, 
  Zap, 
  Users, 
  LayoutGrid,
  Network
} from "lucide-react";

interface TopologyState {
  services: Record<string, boolean>;
  active_blocks_count: number;
}

interface TopologyFlowProps {
  topology: TopologyState | null;
  simRunning: string | null;
  isBackendDown?: boolean;
}

export default function TopologyFlow({ topology, simRunning, isBackendDown }: TopologyFlowProps) {
  const [activeTab, setActiveTab] = useState<"grid" | "diagram">("grid");

  const isConnected = !isBackendDown && !!topology && !!topology.services;
  const isGatewayOk = isConnected ? topology.services["gateway"] === true : false;
  const isAuthOk = isConnected ? topology.services["auth-service"] === true : false;
  const isOrderOk = isConnected ? topology.services["order-service"] === true : false;
  const isPaymentOk = isConnected ? topology.services["payment-service"] === true : false;
  const blockCount = isConnected ? (topology.active_blocks_count || 0) : 0;

  return (
    <div className="space-y-3">
      {/* View Switcher Bar */}
      <div className="flex items-center justify-between pb-1">
        <div className="flex items-center gap-2">
          <button
            onClick={() => setActiveTab("grid")}
            className={`flex items-center gap-1.5 px-3 py-1 rounded-lg text-xs font-medium transition ${
              activeTab === "grid"
                ? "bg-slate-800 text-slate-100 border border-slate-700"
                : "text-slate-400 hover:text-slate-200"
            }`}
          >
            <LayoutGrid className="w-3.5 h-3.5" /> Servis Durum Tablosu
          </button>
          <button
            onClick={() => setActiveTab("diagram")}
            className={`flex items-center gap-1.5 px-3 py-1 rounded-lg text-xs font-medium transition ${
              activeTab === "diagram"
                ? "bg-slate-800 text-slate-100 border border-slate-700"
                : "text-slate-400 hover:text-slate-200"
            }`}
          >
            <Network className="w-3.5 h-3.5" /> Mimari Akış Şeması
          </button>
        </div>
        <span className="text-[11px] font-mono text-slate-400">
          Durum: {isConnected ? <span className="text-emerald-400 font-bold">● Canlı Ağ</span> : <span className="text-slate-500 font-bold">○ Bağlantı Yok</span>}
        </span>
      </div>

      {activeTab === "grid" ? (
        <div className="space-y-2.5">
          {/* Top Row: External Traffic Sources */}
          <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5">
            {/* Legit Traffic (Simulation) */}
            <div className="p-3 rounded-xl bg-slate-950/70 border border-slate-800/80 flex items-center justify-between">
              <div className="flex items-center gap-2.5">
                <div className={`p-2 rounded-lg border ${
                  isConnected 
                    ? "bg-emerald-950/60 border-emerald-800/80 text-emerald-400" 
                    : "bg-slate-900 border-slate-800 text-slate-500"
                }`}>
                  <Users className="w-4 h-4" />
                </div>
                <div>
                  <div className="text-xs font-semibold text-slate-200 flex items-center gap-1.5">
                    Meşru Müşteri Trafiği
                    <span className={`w-2 h-2 rounded-full ${isConnected ? "bg-emerald-500" : "bg-slate-600"}`}></span>
                  </div>
                  <div className="text-[11px] text-slate-400">
                    {isConnected ? "5 Persona • 30 IP Havuzu • Normal Gezinme" : "Simülasyon konteyneri bekleniyor"}
                  </div>
                </div>
              </div>
              <span className={`text-[10px] font-mono px-2 py-0.5 rounded border font-medium ${
                isConnected 
                  ? "bg-emerald-950/80 border-emerald-800 text-emerald-300" 
                  : "bg-slate-900 border-slate-800 text-slate-500"
              }`}>
                {isConnected ? "Aktif Akış" : "Çevrimdışı"}
              </span>
            </div>

            {/* Attack Lab Container */}
            <div className={`p-3 rounded-xl border flex items-center justify-between transition-colors ${
              simRunning 
                ? "bg-rose-950/40 border-rose-700/80" 
                : "bg-slate-950/70 border-slate-800/80"
            }`}>
              <div className="flex items-center gap-2.5">
                <div className={`p-2 rounded-lg border ${
                  simRunning 
                    ? "bg-rose-950 border-rose-700 text-rose-300 animate-pulse" 
                    : "bg-slate-900 border-slate-800 text-slate-500"
                }`}>
                  <Shield className="w-4 h-4" />
                </div>
                <div>
                  <div className="text-xs font-semibold text-slate-200 flex items-center gap-1.5">
                    Siber Saldırı Simülatörü (v2)
                    <span className={`w-2 h-2 rounded-full ${simRunning ? "bg-rose-500 animate-ping" : "bg-slate-600"}`}></span>
                  </div>
                  <div className="text-[11px] text-slate-400">
                    {simRunning ? `Aktif Test: ${simRunning.toUpperCase()}` : "k6, ffuf, hydra, slowhttptest, sqlmap"}
                  </div>
                </div>
              </div>
              <span className={`text-[10px] font-mono px-2 py-0.5 rounded border font-medium ${
                simRunning 
                  ? "bg-rose-950/80 border-rose-700 text-rose-300" 
                  : "bg-slate-900 border-slate-800 text-slate-500"
              }`}>
                {simRunning ? "SALDIRI DEVREDE" : "Hazır"}
              </span>
            </div>
          </div>

          {/* Microservices Grid (4 Clean Services) */}
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-2.5">
            {/* 1. Gateway */}
            <div className="p-3 rounded-xl bg-slate-950/70 border border-slate-800 flex flex-col justify-between">
              <div className="flex items-center justify-between pb-2 border-b border-slate-800/60">
                <div className="flex items-center gap-2">
                  <Shield className={`w-4 h-4 ${isConnected ? "text-cyan-400" : "text-slate-500"}`} />
                  <span className="text-xs font-bold text-slate-200">Nginx Gateway</span>
                </div>
                <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-slate-900 text-slate-400 border border-slate-800">
                  Port 80
                </span>
              </div>
              <div className="pt-2 space-y-1 text-[11px]">
                <div className="flex justify-between text-slate-400">
                  <span>Rol:</span>
                  <span className="text-slate-200">Ters Proxy & Güvenlik Duvarı</span>
                </div>
                <div className="flex justify-between text-slate-400">
                  <span>Dinamik Engel:</span>
                  <span className="font-mono text-rose-400 font-bold">{blockCount} IP</span>
                </div>
                <div className="flex justify-between text-slate-400">
                  <span>Sağlık:</span>
                  <span className={`font-medium flex items-center gap-1 ${
                    !isConnected 
                      ? "text-slate-500" 
                      : isGatewayOk 
                      ? "text-emerald-400" 
                      : "text-rose-400"
                  }`}>
                    {isConnected ? (
                      <>
                        <CheckCircle2 className="w-3 h-3 text-emerald-400" /> Aktif
                      </>
                    ) : (
                      <>
                        <XCircle className="w-3 h-3 text-slate-600" /> Çevrimdışı
                      </>
                    )}
                  </span>
                </div>
              </div>
            </div>

            {/* 2. Auth Service */}
            <div className="p-3 rounded-xl bg-slate-950/70 border border-slate-800 flex flex-col justify-between">
              <div className="flex items-center justify-between pb-2 border-b border-slate-800/60">
                <div className="flex items-center gap-2">
                  <Server className={`w-4 h-4 ${isConnected ? "text-blue-400" : "text-slate-500"}`} />
                  <span className="text-xs font-bold text-slate-200">Kimlik Servisi (Auth)</span>
                </div>
                <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-slate-900 text-slate-400 border border-slate-800">
                  Port 8000
                </span>
              </div>
              <div className="pt-2 space-y-1 text-[11px]">
                <div className="flex justify-between text-slate-400">
                  <span>İş Mantığı:</span>
                  <span className="text-slate-200 font-mono text-[10px]">/auth/login, /verify</span>
                </div>
                <div className="flex justify-between text-slate-400">
                  <span>Protokol:</span>
                  <span className="text-slate-300 font-mono text-[10px]">JWT + Bcrypt</span>
                </div>
                <div className="flex justify-between text-slate-400">
                  <span>Sağlık:</span>
                  <span className={`font-medium flex items-center gap-1 ${
                    !isConnected 
                      ? "text-slate-500" 
                      : isAuthOk 
                      ? "text-emerald-400" 
                      : "text-rose-400"
                  }`}>
                    {isConnected && isAuthOk ? (
                      <>
                        <CheckCircle2 className="w-3 h-3 text-emerald-400" /> 200 OK
                      </>
                    ) : (
                      <>
                        <XCircle className="w-3 h-3 text-rose-400" /> Erişilemiyor
                      </>
                    )}
                  </span>
                </div>
              </div>
            </div>

            {/* 3. Order Service */}
            <div className="p-3 rounded-xl bg-slate-950/70 border border-slate-800 flex flex-col justify-between">
              <div className="flex items-center justify-between pb-2 border-b border-slate-800/60">
                <div className="flex items-center gap-2">
                  <Server className={`w-4 h-4 ${isConnected ? "text-indigo-400" : "text-slate-500"}`} />
                  <span className="text-xs font-bold text-slate-200">Sipariş Servisi (Order)</span>
                </div>
                <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-slate-900 text-slate-400 border border-slate-800">
                  Port 8000
                </span>
              </div>
              <div className="pt-2 space-y-1 text-[11px]">
                <div className="flex justify-between text-slate-400">
                  <span>İş Mantığı:</span>
                  <span className="text-slate-200 font-mono text-[10px]">/orders, /export</span>
                </div>
                <div className="flex justify-between text-slate-400">
                  <span>Hedef:</span>
                  <span className="text-slate-300 font-mono text-[10px]">payment-service</span>
                </div>
                <div className="flex justify-between text-slate-400">
                  <span>Sağlık:</span>
                  <span className={`font-medium flex items-center gap-1 ${
                    !isConnected 
                      ? "text-slate-500" 
                      : isOrderOk 
                      ? "text-emerald-400" 
                      : "text-rose-400"
                  }`}>
                    {isConnected && isOrderOk ? (
                      <>
                        <CheckCircle2 className="w-3 h-3 text-emerald-400" /> 200 OK
                      </>
                    ) : (
                      <>
                        <XCircle className="w-3 h-3 text-rose-400" /> Erişilemiyor
                      </>
                    )}
                  </span>
                </div>
              </div>
            </div>

            {/* 4. Payment Service */}
            <div className={`p-3 rounded-xl border flex flex-col justify-between ${
              !isConnected 
                ? "bg-slate-950/70 border-slate-800" 
                : !isPaymentOk 
                ? "bg-rose-950/40 border-rose-600" 
                : "bg-slate-950/70 border-slate-800"
            }`}>
              <div className="flex items-center justify-between pb-2 border-b border-slate-800/60">
                <div className="flex items-center gap-2">
                  <Zap className={`w-4 h-4 ${
                    !isConnected ? "text-slate-500" : isPaymentOk ? "text-emerald-400" : "text-rose-400"
                  }`} />
                  <span className="text-xs font-bold text-slate-200">Ödeme Servisi (Payment)</span>
                </div>
                <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-slate-900 text-slate-400 border border-slate-800">
                  Port 8000
                </span>
              </div>
              <div className="pt-2 space-y-1 text-[11px]">
                <div className="flex justify-between text-slate-400">
                  <span>İş Mantığı:</span>
                  <span className="text-slate-200 font-mono text-[10px]">/pay (İşlemci)</span>
                </div>
                <div className="flex justify-between text-slate-400">
                  <span>Ağ Erişimi:</span>
                  <span className="text-slate-300 font-mono text-[10px]">İç Ağ (İzole)</span>
                </div>
                <div className="flex justify-between text-slate-400">
                  <span>Sağlık:</span>
                  <span className={`font-bold flex items-center gap-1 ${
                    !isConnected 
                      ? "text-slate-500 font-normal" 
                      : isPaymentOk 
                      ? "text-emerald-400" 
                      : "text-rose-400"
                  }`}>
                    {isConnected && isPaymentOk ? (
                      <>
                        <CheckCircle2 className="w-3 h-3 text-emerald-400" /> 200 OK (Sağlıklı)
                      </>
                    ) : (
                      <>
                        <XCircle className="w-3 h-3 text-rose-400" /> Erişilemiyor
                      </>
                    )}
                  </span>
                </div>
              </div>
            </div>
          </div>

          {/* Defense Status Footer Bar */}
          <div className="p-2.5 rounded-xl border bg-slate-950/50 border-slate-800/80 text-xs flex items-center justify-between gap-3 text-slate-300">
            <div className="flex items-center gap-2">
              <Shield className="w-4 h-4 text-cyan-400 shrink-0" />
              <span>
                <b className="text-slate-100">Otonom Savunma Ajanı (continuous_defense_worker):</b> Nginx erişim logları 3 saniyelik pencerelerle okunmakta, CyberHybridNet derin öğrenme modeliyle L7 siber saldırı analizi ve güvenlik denetimi kesintisiz yürütülmektedir.
              </span>
            </div>
            <span className="font-mono text-[10px] text-slate-400 whitespace-nowrap hidden sm:inline">
              Altyapı: 6 İzole Konteyner
            </span>
          </div>
        </div>
      ) : (
        /* TAB 2: Clean SVG Architecture & Route Diagram */
        <div className="p-4 rounded-xl bg-slate-950/80 border border-slate-800 flex flex-col items-center justify-center min-h-[260px] text-xs">
          <div className="w-full max-w-2xl space-y-4">
            {/* Top Flow: Normal Traffic and Attacker -> Gateway */}
            <div className="flex items-center justify-between gap-4">
              <div className="flex flex-col gap-2 w-1/3">
                <div className={`p-2.5 rounded-lg border text-center font-mono text-[11px] ${
                  isConnected ? "bg-slate-900 border-emerald-800/80 text-slate-200" : "bg-slate-900/40 border-slate-800 text-slate-500"
                }`}>
                  <div className={`font-bold ${isConnected ? "text-emerald-400" : "text-slate-500"}`}>Meşru Müşteri Trafiği</div>
                  <div className="text-[10px] text-slate-400">{isConnected ? "5 Persona • 30 IP" : "Çevrimdışı"}</div>
                </div>
                <div className={`p-2.5 rounded-lg border text-slate-200 text-center font-mono text-[11px] ${
                  simRunning ? "bg-rose-950/60 border-rose-700" : "bg-slate-900 border-slate-800"
                }`}>
                  <div className={`font-bold ${simRunning ? "text-rose-400" : "text-slate-400"}`}>
                    Saldırgan (Attacker)
                  </div>
                  <div className="text-[10px] text-slate-400">
                    {!isConnected ? "Çevrimdışı" : simRunning ? simRunning.toUpperCase() : "Beklemede"}
                  </div>
                </div>
              </div>

              <div className="flex flex-col items-center justify-center text-slate-500 font-mono text-[10px]">
                <ArrowRight className={`w-5 h-5 mb-1 ${isConnected ? "text-cyan-400" : "text-slate-600"}`} />
                <span>Port 80</span>
              </div>

              {/* Gateway in the Middle */}
              <div className="w-1/3 p-3 rounded-xl bg-slate-900 border border-slate-800 text-center space-y-1">
                <div className={`font-bold flex items-center justify-center gap-1.5 ${isConnected ? "text-cyan-300" : "text-slate-400"}`}>
                  <Shield className={`w-3.5 h-3.5 ${isConnected ? "text-cyan-400" : "text-slate-500"}`} /> Nginx Gateway
                </div>
                <div className="text-[10px] text-slate-400">Ters Proxy & Filtreleme</div>
                <div className="text-[10px] font-mono text-rose-400 font-bold">
                  {blockCount} Engelli IP
                </div>
              </div>

              <div className="flex flex-col items-center justify-center text-slate-500 font-mono text-[10px]">
                <ArrowRight className={`w-5 h-5 mb-1 ${isConnected ? "text-indigo-400" : "text-slate-600"}`} />
                <span>İç Ağ</span>
              </div>

              {/* Internal Backend Services */}
              <div className="flex flex-col gap-2 w-1/3">
                <div className="p-2 rounded-lg bg-slate-900 border border-slate-800 text-center font-mono text-[11px]">
                  <div className={`font-bold ${isConnected && isAuthOk ? "text-blue-300" : "text-slate-500"}`}>Auth Servisi</div>
                  <div className="text-[10px] text-slate-400">{isConnected ? "JWT Doğrulama" : "Çevrimdışı"}</div>
                </div>
                <div className="p-2 rounded-lg bg-slate-900 border border-slate-800 text-center font-mono text-[11px]">
                  <div className={`font-bold ${isConnected && isOrderOk ? "text-indigo-300" : "text-slate-500"}`}>Sipariş Servisi</div>
                  <div className="text-[10px] text-slate-400">{isConnected ? "Sipariş & Ödeme İletimi" : "Çevrimdışı"}</div>
                </div>
                <div className="p-2 rounded-lg bg-slate-900 border border-slate-800 text-center font-mono text-[11px]">
                  <div className={`font-bold ${isConnected && isPaymentOk ? "text-emerald-300" : "text-slate-500"}`}>Ödeme Servisi</div>
                  <div className="text-[10px] text-slate-400">{isConnected ? "İşlem Tamamlama" : "Çevrimdışı"}</div>
                </div>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
