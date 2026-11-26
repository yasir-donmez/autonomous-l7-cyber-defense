import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "CyberHybridNet — Otonom L7 Siber Savunma Paneli",
  description:
    "L7 Ağ Geçidi ve CyberHybridNet tabanlı otonom Katman 7 siber tehdit tespiti, açıklanabilir yapay zeka (XAI) ve savunma paneli",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="tr">
      <body className="min-h-screen bg-[#f8fafc] text-slate-900 antialiased selection:bg-indigo-100 selection:text-indigo-900">
        {children}
      </body>
    </html>
  );
}
