import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "Otonom Tehdit Tespiti ve Ağ Savunma Paneli",
  description: "Mikroservis Ağı için LLM Tabanlı Otonom Savunma ve Kendi Kendini İyileştirme Paneli",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="tr" className="dark">
      <body className="min-h-screen bg-[#090d16] text-slate-100 antialiased selection:bg-cyan-500 selection:text-white">
        {children}
      </body>
    </html>
  );
}
