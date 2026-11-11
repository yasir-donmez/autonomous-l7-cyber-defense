"use client";

import React, { useState } from "react";
import { 
  Shield, 
  Server, 
  CheckCircle2, 
  XCircle, 
  AlertTriangle, 
  ArrowRight, 
  RotateCcw, 
  Zap, 
  Users, 
  Bug,
  LayoutGrid,
  Network
} from "lucide-react";

interface TopologyState {
  services: Record<string, boolean>;
  payment_backup_active: boolean;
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
  const isAuthOk = isConnected ? topology.services["auth-service"] === true : false;
  const isOrderOk = isConnected ? topology.services["order-service"] === true : false;
  const isPaymentOk = isConnected ? topology.services["payment-service"] === true : false;
  const isBackupActive = isConnected ? (topology.payment_backup_active || false) : false;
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
            <Network className="w-3.5 h-3.5" /> Ağ Rota Şeması
          </button>
        </div>

        <div className="text-[11px] font-mono">
          {!isConnected ? (
            <span className="text-amber-400 flex items-center gap-1">
              <AlertTriangle className="w-3 h-3" /> API Çevrimdışı (Docker Bekleniyor)
            </span>
          ) : isBackupActive ? (
            <span className="text-amber-400 font-bold flex items-center gap-1">
              <RotateCcw className="w-3 h-3 animate-spin" /> Failover Aktif
            </span>
          ) : (
            <span className="text-emerald-400 font-medium flex items-center gap-1">
              <CheckCircle2 className="w-3 h-3" /> Tüm Servisler Normal (200 OK)
            </span>
          )}
        </div>
      </div>

      {/* TAB 1: Clean, High-Density Service Grid */}
      {activeTab === "grid" ? (
        <div className="space-y-2.5">
          {/* External Traffic Sources Row */}
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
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
                    Meşru Trafik (Simülatör)
                    <span className={`w-2 h-2 rounded-full ${isConnected ? "bg-emerald-500" : "bg-slate-600"}`}></span>
                  </div>
                  <div className="text-[11px] text-slate-400">
                    {isConnected ? "5 Kullanıcı • 30 IP Havuzu • Normal Alışveriş" : "Simülasyon konteyneri bekleniyor"}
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

            {/* Attacker Container */}
            <div className={`p-3 rounded-xl border flex items-center justify-between ${
              simRunning 
                ? "bg-rose-950/30 border-rose-800/80" 
                : "bg-slate-950/70 border-slate-800/80"
            }`}>
              <div className="flex items-center gap-2.5">
                <div className={`p-2 rounded-lg border ${
                  simRunning 
                    ? "bg-rose-950 text-rose-400 border-rose-800" 
                    : "bg-slate-900 text-slate-500 border-slate-800"
                }`}>
                  <Bug className="w-4 h-4" />
                </div>
                <div>
                  <div className="text-xs font-semibold text-slate-200 flex items-center gap-1.5">
                    Saldırgan (Attacker Konteyneri)
                    {simRunning && <span className="w-2 h-2 rounded-full bg-rose-500"></span>}
                  </div>
                  <div className="text-[11px] text-slate-400">
                    {!isConnected 
                      ? "Attacker konteyneri çevrimdışı" 
                      : simRunning 
                      ? `Aktif Test: ${simRunning.toUpperCase()}` 
                      : "İzole docker ağında beklemede"}
                  </div>
                </div>
              </div>
              <span className={`text-[10px] font-mono px-2 py-0.5 rounded border font-medium ${
                !isConnected
                  ? "bg-slate-900 text-slate-500 border-slate-800"
                  : simRunning 
                  ? "bg-rose-950 text-rose-300 border-rose-700 font-bold" 
                  : "bg-slate-900 text-slate-400 border-slate-800"
              }`}>
                {!isConnected ? "Çevrimdışı" : simRunning ? "Saldırıyor" : "Beklemede"}
              </span>
            </div>
          </div>

          {/* Core Microservices Rows */}
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2.5">
            {/* 1. Nginx Gateway */}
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
                  <span className="text-slate-200 font-medium">Ters Proxy & Güvenlik Duvarı</span>
                </div>
                <div className="flex justify-between text-slate-400">
                  <span>Dinamik Blok:</span>
                  <span className="font-mono text-rose-400 font-bold">{blockCount} IP Engelli</span>
                </div>
                <div className="flex justify-between text-slate-400">
                  <span>Durum:</span>
                  <span className={`font-medium flex items-center gap-1 ${
                    !isConnected 
                      ? "text-slate-500" 
                      : "text-emerald-400"
                  }`}>
                    {isConnected ? <CheckCircle2 className="w-3 h-3" /> : <XCircle className="w-3 h-3 text-slate-600" />}
                    {isConnected ? "Aktif & Yönlendiriyor" : "Çevrimdışı (Bağlantı Yok)"}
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
                  Port 8001
                </span>
              </div>
              <div className="pt-2 space-y-1 text-[11px]">
                <div className="flex justify-between text-slate-400">
                  <span>Güvenlik:</span>
                  <span className="text-slate-200 font-mono">HS256 JWT Token</span>
                </div>
                <div className="flex justify-between text-slate-400">
                  <span>Uç Noktalar:</span>
                  <span className="text-slate-300 font-mono text-[10px]">/auth/login, /verify</span>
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
                    {!isConnected ? (
                      <>
                        <XCircle className="w-3 h-3 text-slate-600" /> Çevrimdışı (Bağlantı Yok)
                      </>
                    ) : isAuthOk ? (
                      <>
                        <CheckCircle2 className="w-3 h-3 text-emerald-400" /> 200 OK (Sağlıklı)
                      </>
                    ) : (
                      <>
                        <XCircle className="w-3 h-3 text-rose-400" /> Erişilemiyor (Hata)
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
                  Port 8002
                </span>
              </div>
              <div className="pt-2 space-y-1 text-[11px]">
                <div className="flex justify-between text-slate-400">
                  <span>İş Mantığı:</span>
                  <span className="text-slate-200 font-mono text-[10px]">/orders, /checkout</span>
                </div>
                <div className="flex justify-between text-slate-400">
                  <span>Ödeme Rotası:</span>
                  <span className={`font-mono text-[10px] font-bold ${
                    !isConnected 
                      ? "text-slate-500" 
                      : isBackupActive 
                      ? "text-amber-400" 
                      : "text-cyan-400"
                  }`}>
                    {!isConnected ? "Bilinmiyor" : isBackupActive ? "payment-backup" : "payment-service"}
                  </span>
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
                    {!isConnected ? (
                      <>
                        <XCircle className="w-3 h-3 text-slate-600" /> Çevrimdışı (Bağlantı Yok)
                      </>
                    ) : isOrderOk ? (
                      <>
                        <CheckCircle2 className="w-3 h-3 text-emerald-400" /> 200 OK (Sağlıklı)
                      </>
                    ) : (
                      <>
                        <XCircle className="w-3 h-3 text-rose-400" /> Erişilemiyor (Hata)
                      </>
                    )}
                  </span>
                </div>
              </div>
            </div>

            {/* 4. Payment Service (Primary) */}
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
                  <span className="text-xs font-bold text-slate-200">Birincil Ödeme (Primary)</span>
                </div>
                <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-slate-900 text-slate-400 border border-slate-800">
                  Port 8003
                </span>
              </div>
              <div className="pt-2 space-y-1 text-[11px]">
                <div className="flex justify-between text-slate-400">
                  <span>Rol:</span>
                  <span className="text-slate-200">Birincil İşlemci</span>
                </div>
                <div className="flex justify-between text-slate-400">
                  <span>Durum:</span>
                  <span className={`font-bold flex items-center gap-1 ${
                    !isConnected 
                      ? "text-slate-500 font-normal" 
                      : isPaymentOk 
                      ? "text-emerald-400" 
                      : "text-rose-400"
                  }`}>
                    {!isConnected ? (
                      <>
                        <XCircle className="w-3 h-3 text-slate-600" /> Çevrimdışı (Bağlantı Yok)
                      </>
                    ) : isPaymentOk ? (
                      <>
                        <CheckCircle2 className="w-3 h-3 text-emerald-400" /> Aktif & Sağlıklı
                      </>
                    ) : (
                      <>
                        <XCircle className="w-3 h-3 text-rose-400" /> ÇÖKTÜ (500 Enjekte)
                      </>
                    )}
                  </span>
                </div>
                <div className="flex justify-between text-slate-400">
                  <span>Self-Healing:</span>
                  <span className="font-mono text-[10px] text-slate-400">
                    {!isConnected ? "API Bekleniyor" : isPaymentOk ? "Normal Yükte" : "Trafik Kesildi"}
                  </span>
                </div>
              </div>
            </div>

            {/* 5. Payment Backup (Standby/Failover) */}
            <div className={`p-3 rounded-xl border flex flex-col justify-between ${
              !isConnected 
                ? "bg-slate-950/70 border-slate-800" 
                : isBackupActive 
                ? "bg-amber-950/40 border-amber-600" 
                : "bg-slate-950/70 border-slate-800"
            }`}>
              <div className="flex items-center justify-between pb-2 border-b border-slate-800/60">
                <div className="flex items-center gap-2">
                  <RotateCcw className={`w-4 h-4 ${
                    !isConnected ? "text-slate-500" : isBackupActive ? "text-amber-400" : "text-slate-500"
                  }`} />
                  <span className="text-xs font-bold text-slate-200">Yedek Ödeme (Warm Standby)</span>
                </div>
                <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-slate-900 text-slate-400 border border-slate-800">
                  Port 8004
                </span>
              </div>
              <div className="pt-2 space-y-1 text-[11px]">
                <div className="flex justify-between text-slate-400">
                  <span>Rol:</span>
                  <span className="text-slate-200">Yedek İşlemci (Failover)</span>
                </div>
                <div className="flex justify-between text-slate-400">
                  <span>Durum:</span>
                  <span className={`flex items-center gap-1 ${
                    !isConnected 
                      ? "text-slate-500" 
                      : isBackupActive 
                      ? "text-amber-400 font-bold" 
                      : "text-slate-400"
                  }`}>
                    {!isConnected ? (
                      <>
                        <XCircle className="w-3 h-3 text-slate-600" /> Çevrimdışı (Bağlantı Yok)
                      </>
                    ) : isBackupActive ? (
                      <>
                        <Zap className="w-3 h-3 text-amber-400" /> DEVREDE (FAILOVER)
                      </>
                    ) : (
                      <>
                        <CheckCircle2 className="w-3 h-3 text-slate-500" /> Hazır Beklemede
                      </>
                    )}
                  </span>
                </div>
                <div className="flex justify-between text-slate-400">
                  <span>Trafik Aktarımı:</span>
                  <span className="font-mono text-[10px] text-slate-400">
                    {!isConnected ? "API Bekleniyor" : isBackupActive ? "%100 Aktif (0 Kesinti)" : "Beklemede"}
                  </span>
                </div>
              </div>
            </div>

            {/* 6. AI Defense Controller Agent */}
            <div className="p-3 rounded-xl bg-slate-950/70 border border-slate-800 flex flex-col justify-between">
              <div className="flex items-center justify-between pb-2 border-b border-slate-800/60">
                <div className="flex items-center gap-2">
                  <Shield className={`w-4 h-4 ${isConnected ? "text-purple-400" : "text-slate-500"}`} />
                  <span className="text-xs font-bold text-slate-200">Savunma Ajanı (MAPE-K)</span>
                </div>
                <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-slate-900 text-slate-400 border border-slate-800">
                  Port 8000
                </span>
              </div>
              <div className="pt-2 space-y-1 text-[11px]">
                <div className="flex justify-between text-slate-400">
                  <span>Mimari:</span>
                  <span className="text-slate-200 font-mono text-[10px]">Analist + Müfettiş (ReAct)</span>
                </div>
                <div className="flex justify-between text-slate-400">
                  <span>Denetim Kuralı:</span>
                  <span className="text-emerald-400 font-mono text-[10px]">Allowlist & Kırmızı Çizgi</span>
                </div>
                <div className="flex justify-between text-slate-400">
                  <span>Durum:</span>
                  <span className={`font-mono text-[10px] ${isConnected ? "text-emerald-400" : "text-slate-500"}`}>
                    {isConnected ? "Döngü 3s / Nginx < 50ms" : "Çevrimdışı (localhost:8000 kapalı)"}
                  </span>
                </div>
              </div>
            </div>
          </div>

          {/* Dynamic Self-Healing Explanation Bar */}
          <div className={`p-2.5 rounded-xl border text-xs flex items-center justify-between gap-3 ${
            !isConnected 
              ? "bg-slate-950/40 border-slate-800 text-slate-400"
              : isBackupActive 
              ? "bg-amber-950/30 border-amber-800/80 text-amber-200" 
              : "bg-slate-950/50 border-slate-800/80 text-slate-300"
          }`}>
            <div className="flex items-center gap-2">
              <RotateCcw className={`w-4 h-4 shrink-0 ${
                !isConnected ? "text-slate-600" : isBackupActive ? "text-amber-400" : "text-slate-500"
              }`} />
              <div>
                {!isConnected ? (
                  <span>
                    <b className="text-slate-300">Telemetri Alınamıyor:</b> Docker konteynerleri veya Savunma Ajanı (`agents/main.py`) çalışmadığı için mikroservis sağlık durumu okunamıyor.
                  </span>
                ) : isBackupActive ? (
                  <span>
                    <b className="text-amber-300">Self-Healing Doğrulandı:</b> Birincil ödeme servisinde hata tespit edildi. Sipariş servisi tüm gelen siparişleri otomatik olarak kesintisiz yedek servise aktardı.
                  </span>
                ) : (
                  <span>
                    <b className="text-slate-200">Self-Healing Hazır:</b> Birincil ödeme servisi normal çalışıyor. Bir arıza durumunda sipariş servisi trafiği milisaniyeler içinde yedek servise yönlendirecektir.
                  </span>
                )}
              </div>
            </div>
            <span className="font-mono text-[10px] text-slate-500 whitespace-nowrap hidden sm:inline">
              Hedef: {!isConnected ? "Bağlantı Yok" : isBackupActive ? "payment-backup" : "payment-service"}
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
                  <div className={`font-bold ${isConnected ? "text-emerald-400" : "text-slate-500"}`}>Meşru Trafik (Simülatör)</div>
                  <div className="text-[10px] text-slate-400">{isConnected ? "5 Kullanıcı • 30 IP" : "Çevrimdışı"}</div>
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
                  <div className="text-[10px] text-slate-400">{isConnected ? "Failover Router" : "Çevrimdışı"}</div>
                </div>
              </div>
            </div>

            {/* Bottom Flow: Order -> Primary vs Backup Payment */}
            <div className="pt-3 border-t border-slate-800/80 flex items-center justify-end gap-3 text-[11px]">
              <span className="text-slate-400 font-mono text-[10px]">Ödeme Rotası:</span>
              <div className={`px-3 py-1.5 rounded-lg border font-mono ${
                !isConnected
                  ? "bg-slate-900 border-slate-800 text-slate-500"
                  : !isPaymentOk 
                  ? "bg-rose-950/40 border-rose-800 text-rose-300 font-bold" 
                  : "bg-emerald-950/40 border-emerald-800 text-emerald-300 font-bold"
              }`}>
                Birincil: {!isConnected ? "Çevrimdışı" : isPaymentOk ? "Sağlıklı (Aktif)" : "Arızalı (500)"}
              </div>
              <ArrowRight className="w-4 h-4 text-slate-600" />
              <div className={`px-3 py-1.5 rounded-lg border font-mono ${
                !isConnected
                  ? "bg-slate-900 border-slate-800 text-slate-500"
                  : isBackupActive 
                  ? "bg-amber-950 text-amber-300 border-amber-600 font-bold" 
                  : "bg-slate-900 border-slate-800 text-slate-500"
              }`}>
                Yedek: {!isConnected ? "Çevrimdışı" : isBackupActive ? "DEVREDE (Failover)" : "Standby"}
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
