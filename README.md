# 🛡️ Otonom Ağ Savunma ve Kendi Kendini İyileştiren Mikroservis Mimarisi

[![Docker](https://img.shields.io/badge/Docker-Compose-2496ED?logo=docker&logoColor=white)](https://www.docker.com/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.110-009688?logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![Next.js](https://img.shields.io/badge/Next.js-14.2-black?logo=next.js&logoColor=white)](https://nextjs.org/)
[![Ollama](https://img.shields.io/badge/Ollama-Llama_3.2_3B-white?logo=ollama&logoColor=black)](https://ollama.com/)
[![TailwindCSS](https://img.shields.io/badge/TailwindCSS-3.4-38B2AC?logo=tailwind-css&logoColor=white)](https://tailwindcss.com/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

Bu proje; Docker üzerinde izole bir ağda koşan mikroservislere yönelik DoS/DDoS, kaba kuvvet (brute-force), dizin tarama (path scanning) ve meşru izdiham (flash crowd) senaryolarını **tamamen yerel çalışan LLM (Llama 3.2 3B) ajanları ve IBM MAPE-K referans mimarisi** ile otonom olarak tespit eden, savunan ve kendi kendini iyileştiren kapalı döngü bir siber savunma sistemidir.

---

## 📸 Canlı Kontrol Paneli (Next.js Dashboard)

Sistem `http://localhost:3000` adresinde modern, koyu temalı ve canlı reaktif bir arayüz sunar:
- **Canlı Trafik Dalgası (Sparkline):** Anlık istek hızını (req/s) canlı SVG eğrisiyle görselleştirir.
- **Gruplanmış MAPE-K Döngü Kartları:** Her 3 saniyede bir Gözlem, Teşhis, Müdahale ve İcra adımlarını tek paket halinde sunar.
- **Yapay Zeka Düşünce Akışı (Scratchpad):** Llama 3.2 3B modelinin insan analist gibi Türkçe muhakeme sürecini canlı görüntüler.
- **Mikroservis Ağ Topolojisi:** Konteynerlerin canlı sağlık durumunu ve Warm Standby yedek ödeme geçişini gösterir.
- **Jüri Sunum Kılavuzu:** 5 farklı senaryoyu tek tıkla tetikleyen interaktif simülatör.

---

## 🏗️ Sistem Mimarisi

```
                                [ İstemciler ]
                                      │
                                      ▼
                        ┌───────────────────────────┐
                        │    Nginx Gateway (:80)    │ ◄─── (Dinamik IP Engelleme)
                        └─────────────┬─────────────┘
                                      │ JSON Access Logs
                                      ▼
        ┌───────────────────────────────────────────────────────────┐
        │        Otonom Savunma Ajanı (FastAPI + LLM :8000)         │
        │                                                           │
        │   [GÖZLEM] ───➔ [TEŞHİS] ───➔ [MÜDAHALE] ───➔ [UYGULAYICI]│
        │   (Nginx Log)   (Llama 3.2)   (Guardrail)    (Nginx Reload│
        └─────────────────────────────┬─────────────────────────────┘
                                      │
                    ┌─────────────────┴─────────────────┐
                    ▼                                   ▼
        ┌──────────────────────┐             ┌──────────────────────┐
        │  auth-service (:8000)│             │ order-service (:8000)│
        └──────────────────────┘             └──────────┬───────────┘
                                                        │
                                           ┌────────────┴────────────┐
                                           ▼ (Aktif)                 ▼ (Standby)
                                ┌──────────────────────┐  ┌──────────────────────┐
                                │ payment-service      │  │ payment-backup       │
                                └──────────────────────┘  └──────────────────────┘
```

---

## 🚀 Hızlı Başlangıç

### 1. Gereksinimler
- **Docker Desktop** (WSL2 / Linux Containers aktif)
- **Ollama** (Yerel LLM motoru)
- **Node.js 18+** (Web paneli için)

### 2. Modeli İndirme
Yerel ortamda terminali açın:
```bash
ollama pull llama3.2:3b
```

### 3. Altyapıyı Başlatma
Proje ana dizininde:
```bash
docker compose up --build -d
```
Tüm konteynerler (`nginx-gateway`, `auth-service`, `order-service`, `payment-service`, `payment-backup`, `defense-agent`, `locust-traffic`, `attacker-container`) izole ağda ayağa kalkar.

### 4. Web Kontrol Panelini Başlatma
Yeni bir terminalde:
```bash
cd dashboard
npm install
npm run build
npm start
```
Tarayıcınızda **`http://localhost:3000`** adresine gidin.

---

## 🎯 Canlı Demo ve Senaryolar

Web paneli üzerindeki sağ taraftaki **"Jüri Sunum Kılavuzu"** butonlarını kullanarak senaryoları canlı test edebilirsiniz:

1. **DoS Saldırısı Başlat:** Tek IP üzerinden saniyede 60 istek gönderilir; sistem 45 milisaniyede IP'yi Nginx'te engeller ve trafik dalgası söner.
2. **Brute-Force Saldırısı:** `/auth/login` uç noktasına şifre kırma saldırısı yapılır; LLM Scratchpad düşünce akışıyla brute-force teşhisi koyar ve IP'yi bloke eder.
3. **Flash Crowd (Meşru Yoğunluk):** Çok sayıda kullanıcıdan hatasız yoğun trafik gelir; LLM bunun meşru olduğunu anlar ve **0 engelleme** ile yanlış alarmı önler.
4. **Endpoint Tarama:** Gizli dizin taramaları (404) yakalanır.
5. **Ödemeyi Çökert (Self-Healing):** Ana ödeme servisine 500 hatası enjekte edilir; Sipariş servisi milisaniyeler içinde trafiği hazır bekleyen **Yedek Ödeme Servisine** aktarır.

---

## 📚 Dokümantasyon Dizini

- **[ARCHITECTURE.md](ARCHITECTURE.md):** Ayrıntılı MAPE-K kapalı döngü tasarımı ve güvenlik sınırları (Guardrails).
- **[AJANLAR_VE_PROMPTLAR.md](AJANLAR_VE_PROMPTLAR.md):** 4 savunma ajanının görevleri, yetenekleri, tam sistem istemleri (prompts) ve canlı düşünce akışı (scratchpad) mekanizmaları.
- **[JURI_DEMO_KILAVUZU.md](JURI_DEMO_KILAVUZU.md):** Tez jürisi ve danışman sunumu için adım adım konuşma metni ve senaryo kılavuzu.
- **[API_DOKUMANTASYONU.md](API_DOKUMANTASYONU.md):** Savunma ajanı ve mikroservis REST API uç noktaları.
- **[SUNUM_NOTLARI.md](SUNUM_NOTLARI.md):** 9 slaytlık sunum slaytı rehberi.

---

## 📜 Lisans

Bu proje [MIT Lisansı](LICENSE) altında lisanslanmıştır.  
Geliştirici: **Yasir Dönmez (2026)**
