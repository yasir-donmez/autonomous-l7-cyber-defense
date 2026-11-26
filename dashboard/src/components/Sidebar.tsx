"use client";

import React from "react";
import {
  Shield,
  LayoutDashboard,
  BrainCircuit,
  FileSearch,
  Network,
} from "lucide-react";
import type { TabKey } from "../lib/types";

interface SidebarProps {
  activeTab: TabKey;
  onTabChange: (tab: TabKey) => void;
  isConnected: boolean;
  activeBlocksCount: number;
  threatCyclesCount: number;
}

const NAV_ITEMS: Array<{
  key: TabKey;
  label: string;
  subtitle: string;
  icon: React.ComponentType<{ className?: string }>;
}> = [
  {
    key: "overview",
    label: "Komuta Merkezi",
    subtitle: "Canlı trafik & simülatör",
    icon: LayoutDashboard,
  },
  {
    key: "xai",
    label: "XAI & Model",
    subtitle: "Dikkat & Hold-Out raporu",
    icon: BrainCircuit,
  },
  {
    key: "forensics",
    label: "Adli Kayıtlar",
    subtitle: "Döngü & karar akışı",
    icon: FileSearch,
  },
  {
    key: "topology",
    label: "Ağ Topolojisi",
    subtitle: "6 servis & kırmızı çizgi",
    icon: Network,
  },
];

export default function Sidebar({
  activeTab,
  onTabChange,
  isConnected,
  activeBlocksCount,
  threatCyclesCount,
}: SidebarProps) {
  return (
    <aside className="w-full lg:w-64 lg:shrink-0 lg:sticky lg:top-0 lg:h-screen bg-white border-b lg:border-b-0 lg:border-r border-slate-200 flex flex-col justify-between">
      <div>
        {/* Brand Header */}
        <div className="px-5 py-4 lg:py-5 border-b border-slate-100 flex items-center gap-3">
          <div className="w-9 h-9 rounded-lg bg-indigo-50 border border-indigo-200 flex items-center justify-center shrink-0">
            <Shield className="w-5 h-5 text-indigo-600" />
          </div>
          <div className="min-w-0">
            <h1 className="text-sm font-semibold text-slate-900 tracking-tight truncate">
              CyberHybridNet
            </h1>
            <p className="text-[11px] font-medium text-slate-500 truncate">
              L7 Otonom Siber Savunma
            </p>
          </div>
        </div>

        {/* Navigation */}
        <nav className="p-3 grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-1 gap-1.5">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = activeTab === item.key;
            const badgeCount =
              item.key === "overview"
                ? activeBlocksCount
                : item.key === "forensics"
                  ? threatCyclesCount
                  : 0;

            return (
              <button
                key={item.key}
                type="button"
                onClick={() => onTabChange(item.key)}
                className={`w-full text-left px-2.5 sm:px-3 py-2.5 rounded-lg border transition-colors flex items-center justify-between gap-2 ${
                  active
                    ? "bg-indigo-50/90 border-indigo-200 text-indigo-700"
                    : "bg-transparent border-transparent text-slate-600 hover:bg-slate-50 hover:text-slate-900"
                }`}
              >
                <div className="flex items-center gap-2.5 min-w-0">
                  <Icon
                    className={`w-4 h-4 shrink-0 ${
                      active ? "text-indigo-600" : "text-slate-400"
                    }`}
                  />
                  <div className="min-w-0">
                    <div className="text-xs sm:text-sm font-medium leading-tight truncate">
                      {item.label}
                    </div>
                    <div className="hidden lg:block text-[11px] text-slate-400 truncate mt-0.5">
                      {item.subtitle}
                    </div>
                  </div>
                </div>
                {badgeCount > 0 && (
                  <span
                    className={`px-1.5 py-0.5 rounded-full text-[11px] font-semibold tabular-nums shrink-0 ${
                      item.key === "overview"
                        ? "bg-rose-100 text-rose-700"
                        : "bg-indigo-100 text-indigo-700"
                    }`}
                  >
                    {badgeCount}
                  </span>
                )}
              </button>
            );
          })}
        </nav>
      </div>

      {/* Architecture Footer */}
      <div className="hidden lg:block p-4 border-t border-slate-100">
        <div className="rounded-lg bg-slate-50 border border-slate-200/80 p-3 space-y-2">
          <div className="flex items-center justify-between">
            <span className="text-[11px] font-medium text-slate-500">
              Savunma Ajanı API
            </span>
            <span className="inline-flex items-center gap-1.5 text-[11px] font-semibold">
              <span
                className={`w-2 h-2 rounded-full ${
                  isConnected ? "bg-emerald-500" : "bg-rose-500"
                }`}
              />
              <span className={isConnected ? "text-emerald-700" : "text-rose-700"}>
                {isConnected ? "Çevrimiçi" : "Çevrimdışı"}
              </span>
            </span>
          </div>
          <div className="pt-1.5 border-t border-slate-200/70 grid grid-cols-2 gap-1.5 text-[11px] text-slate-600 tabular-nums">
            <div>
              <span className="text-slate-400 block">Pencere</span>
              <span className="font-medium text-slate-700">8 × 3s = 24s</span>
            </div>
            <div>
              <span className="text-slate-400 block">Tensör</span>
              <span className="font-medium text-slate-700">24 Öznitelik</span>
            </div>
          </div>
        </div>
      </div>
    </aside>
  );
}
