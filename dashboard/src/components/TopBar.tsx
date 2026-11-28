"use client";

import React from "react";
import { Pause, Play, RotateCcw, RefreshCw } from "lucide-react";
import type { TabKey } from "../lib/types";

interface TopBarProps {
  activeTab: TabKey;
  isConnected: boolean;
  hasActiveThreat: boolean;
  lastUpdated: string;
  isPaused: boolean;
  isResetting: boolean;
  onTogglePause: () => void;
  onRefreshNow: () => void;
  onReset: () => void;
}

const TAB_TITLES: Record<TabKey, { title: string; description: string }> = {
  overview: {
    title: "Canlı Komuta Merkezi",
    description: "Gerçek zamanlı L7 trafik akışı, aktif Ağ Geçidi müdahaleleri ve senaryo simülatörü",
  },
  xai: {
    title: "Yapay Zeka & Açıklanabilirlik (XAI)",
    description: "CyberHybridNet 6 sınıf olasılıkları, 8 adımlı zamansal dikkat ve VerifierAgent denetimi",
  },
  forensics: {
    title: "Döngü & Adli Kayıtlar",
    description: "3s gözlem → derin öğrenme teşhisi → kırmızı çizgi denetimi → Ağ Geçidi icra izleri",
  },
  topology: {
    title: "Mikroservis Ağ Topolojisi",
    description: "Ağ Geçidi, FastAPI servisleri, simülasyon motoru ve otonom savunma döngüsü",
  },
};

export default function TopBar({
  activeTab,
  isConnected,
  hasActiveThreat,
  lastUpdated,
  isPaused,
  isResetting,
  onTogglePause,
  onRefreshNow,
  onReset,
}: TopBarProps) {
  const meta = TAB_TITLES[activeTab];

  return (
    <header className="bg-white/95 backdrop-blur border-b border-slate-200 px-5 py-3.5 flex flex-wrap items-center justify-between gap-3 sticky top-0 z-20">
      <div className="min-w-0">
        <div className="flex items-center gap-2.5 flex-wrap">
          <h2 className="text-base sm:text-lg font-semibold text-slate-900 tracking-tight">
            {meta.title}
          </h2>
          {!isConnected ? (
            <span className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-xs font-medium bg-slate-100 text-slate-600 border border-slate-200">
              <span className="w-1.5 h-1.5 rounded-full bg-slate-400" />
              Bağlantı Bekleniyor
            </span>
          ) : hasActiveThreat ? (
            <span className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-xs font-medium bg-rose-50 text-rose-700 border border-rose-200">
              <span className="w-1.5 h-1.5 rounded-full bg-rose-500 animate-pulse" />
              Tehdit Tespit Edildi
            </span>
          ) : (
            <span className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-xs font-medium bg-emerald-50 text-emerald-700 border border-emerald-200">
              <span className="w-1.5 h-1.5 rounded-full bg-emerald-500" />
              Sistem Güvenli
            </span>
          )}
        </div>
        <p className="text-xs text-slate-500 mt-0.5 truncate">{meta.description}</p>
      </div>

      <div className="flex items-center gap-2">
        <span className="hidden sm:inline text-xs text-slate-400 tabular-nums mr-1">
          Son güncelleme: {lastUpdated || "—"}
        </span>

        <button
          type="button"
          onClick={onRefreshNow}
          title="Şimdi Yenile"
          className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg text-xs font-medium bg-white border border-slate-200 text-slate-700 hover:bg-slate-50 transition-colors"
        >
          <RefreshCw className="w-3.5 h-3.5 text-slate-500" />
          <span className="hidden md:inline">Yenile</span>
        </button>

        <button
          type="button"
          onClick={onTogglePause}
          className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium border transition-colors ${
            isPaused
              ? "bg-amber-50 border-amber-200 text-amber-800 hover:bg-amber-100"
              : "bg-white border-slate-200 text-slate-700 hover:bg-slate-50"
          }`}
        >
          {isPaused ? (
            <>
              <Play className="w-3.5 h-3.5" />
              Devam Et
            </>
          ) : (
            <>
              <Pause className="w-3.5 h-3.5 text-slate-500" />
              Duraklat
            </>
          )}
        </button>

        <button
          type="button"
          onClick={onReset}
          disabled={isResetting || !isConnected}
          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium bg-white border border-slate-200 text-rose-700 hover:bg-rose-50 hover:border-rose-200 disabled:opacity-50 disabled:cursor-not-allowed transition-colors"
        >
          <RotateCcw className={`w-3.5 h-3.5 ${isResetting ? "animate-spin" : ""}`} />
          Sıfırla
        </button>
      </div>
    </header>
  );
}
