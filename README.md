# 🛡️ Otonom Ağ Savunma ve Kendi Kendini İyileştiren Mikroservis Mimarisi

[![Docker](https://img.shields.io/badge/Docker-Compose-2496ED?logo=docker&logoColor=white)](https://www.docker.com/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.110-009688?logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![Next.js](https://img.shields.io/badge/Next.js-14.2-black?logo=next.js&logoColor=white)](https://nextjs.org/)
[![Ollama](https://img.shields.io/badge/Ollama-Qwen3_4B_ReAct-white?logo=ollama&logoColor=black)](https://ollama.com/)
[![TailwindCSS](https://img.shields.io/badge/TailwindCSS-3.4-38B2AC?logo=tailwind-css&logoColor=white)](https://tailwindcss.com/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

Bu proje; Docker üzerinde izole bir ağda koşan mikroservislere yönelik DoS/DDoS, kaba kuvvet (brute-force), dizin tarama (path scanning), meşru izdiham (flash crowd) ve zararlı yazılım / enfekte host ağ davranışları (C2 beaconing, veri sızdırma, yanal hareket) senaryolarını **tamamen yerel çalışan JSON ReAct LLM (Qwen3 4B / Qwen2.5 / Llama 3.2) çoklu ajanları, çift LLM müzakere döngüsü ve sınırlandırılmış özerklik (bounded autonomy)** prensipleri ile otonom olarak tespit eden, savunan ve kendi kendini iyileştiren kapalı döngü bir siber savunma sistemidir.

> [!IMPORTANT]
> **Kapsam ve Dürüst Sınırlar (Scope & Boundaries):**
> Bu sistem bir uç nokta antivirüsü (EDR/AV) ya da dosya/ikili (binary) zararlı kod analizörü **değildir**. Sistem, ağ seviyesinde (Nginx Gateway logları ve telemetri tamponu üzerinden) enfekte olmuş bir istemci ya da iç servisin sergilediği **ağ davranış anomalilerini** tespit eder:
> 1. **C2 Beaconing:** Düşük gecikme varyansı (düşük jitter, CV < %25) ve sabit zaman aralıklı komuta kontrol sinyalleşmesi.
> 2. **Veri Sızdırma (Data Exfiltration):** Taban çizgisinin katbekat üzerinde anormal büyük yanıt/veri transferleri (örn. `/orders/export`).
> 3. **Yanal Hareket (Lateral Movement):** İç ağ mikroservis alanları ve gizli uç noktalar arasında yanal keşif taramaları.
> Meşru yük testleri (Locust) ve periyodik sağlık kontrolleri (Prometheus/Healthcheck) korumalıdır; korumalı altyapı bileşenleri ise kırmızı çizgi kuralıyla güvence altındadır.

---

## 📸 Canlı Kontrol Paneli (Next.js Dashboard)

Sistem `http://localhost:3000` adresinde modern, koyu temalı ve canlı reaktif bir arayüz sunar:
- **Canlı Trafik Dalgası (Sparkline):** Anlık istek hızını (req/s) bağımsız 3s gözlem döngüsünden kesintisiz çeker.
- **Gruplanmış Döngü Kartları & ReAct Adımları:** Her döngüde `Düşünce ➔ Araç Çağrısı ➔ Gözlem ➔ Nihai Karar` adımlarını sıralı olarak görselleştirir.
- **2 Turlu Müzakere Rozeti:** Güvenlik Müfettişi'nin vetosu durumunda Saldırı Analisti'nin revizyon turunu (`Tur 2 - Revizyon`) görüntüler.
- **Sınırlandırılmış Özerklik Kalkanı:** Kod seviyesinde uygulanan kritik kırmızı çizgi (`Allowlist`, `Blok Taşkını Koruması`) engellerini denetim günlüğü olarak listeler.
- **Canlı Ajan Durumu:** Ajan ReAct döngüsündeyken nabız atan `Ajan Düşünüyor...` rozeti sunar.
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
        │        Otonom Savunma Ajanı (FastAPI + JSON ReAct :8000)  │
        │                                                           │
        │   [GÖZLEM (3s)] ──➔ [ANALİST (LLM 1)] ⇄ [MÜFETTİŞ (LLM 2)]│
        │   (100-Pencere)     (Qwen3 4B ReAct)    (2 Tur Müzakere)  │
        │                              │                            │
        │                              ▼                            │
        │   [UYGULAYICI] ◄──── [KIRMIZI ÇİZGİ KORUMASI (Kod)]       │
        │   (Nginx Reload)     (Allowlist + Max 5 Blok/Dk)          │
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
- **Python 3.11+** (Testler ve yerel geliştirme için)
- **Ollama** (Yerel LLM motoru: varsayılan `qwen3:4b`, yedekler `qwen2.5:3b` veya `llama3.2:3b`)
- **Node.js 18+** (Web paneli için)

### 2. Çevre Değişkenleri (.env)
Proje kök dizinindeki örnek şablonu kopyalayın:
```bash
cp .env.example .env
```

### 3. Modeli İndirme
Yerel ortamda terminali açın:
```bash
ollama pull qwen3:4b
```
*(Düşük donanımlı sistemler için `.env` dosyasında `OLLAMA_MODEL=qwen2.5:3b` veya `llama3.2:3b` seçilebilir).*

### 4. Testleri ve Linter'ı Çalıştırma
Tüm birim/entegrasyon testlerini ve kod kalite denetimini koşturun:
```bash
# Python bağımlılıklarını kurma
pip install -r agents/requirements.txt -r services/auth_service/requirements.txt
pip install pytest ruff

# Linter kontrolü
ruff check .

# Otomatik testleri çalıştırma (Mock tabanlı LLM/Docker testleri)
pytest -v
```

### 5. Altyapıyı Başlatma
Docker Compose ile tüm mikroservisleri ayağa kaldırın:
```bash
docker compose up --build -d
```
Tüm konteynerler (`nginx-gateway`, `auth-service`, `order-service`, `payment-service`, `payment-backup`, `defense-agent`, `locust-traffic`, `attacker-container`) izole ağda ayağa kalkar.

### 6. Web Kontrol Panelini Başlatma
Yeni bir terminalde:
```bash
cd dashboard
npm install
npm run build
npm start
```
Tarayıcınızda **`http://localhost:3000`** adresine gidin. Interactive ReactFlow ağ topolojisi ve canlı savunma paneli yüklenecektir.

---

## 🎯 Canlı Demo ve Senaryolar

Web paneli üzerindeki sağ taraftaki **"Jüri Sunum Kılavuzu"** butonlarını kullanarak senaryoları canlı test edebilirsiniz:

1. **DoS Saldırısı Başlat:** Tek IP üzerinden saniyede 60 istek gönderilir; sistem 45 milisaniyede IP'yi Nginx'te engeller ve trafik dalgası söner.
2. **Akıllı Brute-Force (Credential Stuffing):** `/auth/login` uç noktasına değişken gecikmeli ve sahte Chrome User-Agent ile şifre kırma saldırısı yapılır; adli araçlarla 401 yetki hataları tespit edilir ve engellenir.
3. **Flash Crowd (Meşru İzdiham):** Çok sayıda kullanıcıdan sıfır hata oranıyla yoğun trafik gelir; Güvenlik Müfettişi bunu meşru izdiham olarak onaylar ve masum istemcileri korur (**0 engelleme**).
4. **OWASP Dizin Keşfi (Fuzzing / Scan):** Gobuster sözlüğü ile gizli sistem dosyaları (`.env`, `.git`, `.sql`) taranır; yüksek 404 dizin taraması tespit edilip Gateway'de filtrelenir.
5. **Zararlı Yazılım / Enfekte Host Davranışı (C2 & Exfiltration):** Düşük jitter'lı periyodik komuta kontrol sinyali (beaconing), `/orders/export` üzerinden anormal büyük yanıt gövdeleriyle veri sızdırma ve iç servis yanal hareket anomalileri yakalanır; hedef IP izole edilir / engellenir.
6. **Kendi Kendini İyileştirme (Self-Healing):** Ana ödeme servisi çöktüğünde Sipariş servisi milisaniyeler içinde trafiği hazır bekleyen **Yedek Ödeme Servisine** aktarır; ana servis sağlığına kavuştuğunda trafik otonom olarak geri alınır.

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
