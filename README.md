# 🛡️ Otonom L7 Siber Savunma ve Kendi Kendini İyileştiren Mikroservis Mimarisi

[![Docker](https://img.shields.io/badge/Docker-Compose-2496ED?logo=docker&logoColor=white)](https://www.docker.com/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.110-009688?logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![PyTorch](https://img.shields.io/badge/PyTorch-CyberHybridNet-EE4C2C?logo=pytorch&logoColor=white)](https://pytorch.org/)
[![Next.js](https://img.shields.io/badge/Next.js-14.2-black?logo=next.js&logoColor=white)](https://nextjs.org/)
[![Ruff](https://img.shields.io/badge/Linter-Ruff-D7FF64?logo=ruff&logoColor=black)](https://docs.astral.sh/ruff/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

Bu proje; Docker üzerinde izole bir mikroservis ağının önünde çalışan **Katman 7 (HTTP) Ağ Geçidi** erişim loglarını (`access.json.log`) gerçek zamanlı analiz ederek L7 saldırılarını tespit eden ve sınırlandırılmış özerklik (bounded autonomy) prensibiyle dinamik müdahale uygulayan kapalı döngü bir siber savunma sistemidir.

Karar mekanizması; **`1D-CNN + BiLSTM + Single-Head Additive Temporal Attention`** tabanlı [**`CyberHybridNet`**](agents/ml/model.py) derin öğrenme modeli ile tüm aktif istemcileri tek ileri geçişte (`batch inference`) değerlendirir ve deterministik [**`VerifierAgent`**](agents/verifier.py) kırmızı çizgi güvenlik kalkanından geçirerek Ağ Geçidi üzerinde engelleme, hız sınırlama veya izole etme uygular.

> [!IMPORTANT]
> **Kapsam ve Dürüst Sistem Sınırları:**
> Bu sistem bir uç nokta antivirüsü (EDR/AV) ya da L2–L4 ağ paket/binary zararlı kod analizörü **değildir**. Yalnızca Katman 7 HTTP telemetrisi üzerinden istemci başına zamansal davranış (`[N, 8, 24]`, `8 × 3s = 24s` kayan pencere) analizi yapar:
> - **Hacimsel & Soket DoS (`L7_DOS`):** Yüksek RPS HTTP Flood ve Ağ Geçidi `client_header_timeout` (`408`) kaynaklı Slowloris saldırıları.
> - **Kimlik Doğrulama Kaba Kuvvet (`BRUTE_FORCE`):** Sözlük saldırısı, credential stuffing ve düşük hızlı password spraying (`401` odaklı).
> - **Web Keşif ve Enjeksiyon Taramaları (`WEB_SCAN`):** Dizin taraması (`404`) ile Path Traversal, XSS ve SQLi probing imzaları.
> - **Periyodik C2 ve Veri Sızdırma (`C2_EXFIL`):** Sahte URL anahtar kelimesi olmaksızın, kayan 24s pencerede düşük zamanlama varyansı (`CV`, `beacon_score`) ve `/orders/export` üzerinden yüksek boyutlu yanıt çekimi.
>
> Altyapı bileşenleri (`127.0.0.1`, `auth-service`, `gateway` vb.) ve meşru kullanıcılar (`NORMAL`, `FLASH_CROWD`) deterministik kırmızı çizgi kuralları ile korunur.

---

## 🏗️ Sistem Mimarisi

```
                        [ İstemciler & cyber-simulation ]
                                       │
                                       ▼
                     ┌───────────────────────────────────┐
                     │        nginx-gateway (:80)        │ ◄── Dinamik blocklist.conf / ratelimit.conf
                     └─────────────────┬─────────────────┘
                                       │ JSON Access Logs (access.json.log)
                                       ▼
        ┌─────────────────────────────────────────────────────────────┐
        │          defense-agent (FastAPI + CyberHybridNet :8000)     │
        │                                                             │
        │  [ObserverAgent]   ➔ [DiagnosticianAgent] ➔ [VerifierAgent] │
        │  3s pencere / 24s    [K, 8, 24] Batch CNN   Güven + Kırmızı │
        │  kayan bellek        + BiLSTM + Attention   Çizgi Denetimi  │
        │                                                   │         │
        │  [Executor] ◄─────────────── [ResponderAgent] ◄───┘         │
        │  Ağ Geçidi Kural / Isolate   Eylem Planı & TTL              │
        └──────────────────────────────┬──────────────────────────────┘
                                       │
                   ┌───────────────────┴───────────────────┐
                   ▼                                       ▼
        ┌──────────────────────┐                ┌──────────────────────┐
        │ auth-service (:8000) │                │ order-service (:8000)│
        └──────────────────────┘                └──────────┬───────────┘
                                                           │
                                                           ▼
                                                ┌──────────────────────┐
                                                │payment-service (:8000)
                                                └──────────────────────┘
```

---

## 🎯 6 Kanonik L7 Trafik Sınıfı ve Varsayılan Eylemler

| İndeks | Sınıf Adı | Teknik Tanım | MITRE ATT&CK | Varsayılan Eylem |
|---:|---|---|---|---|
| `0` | `NORMAL` | 4 personalı Poisson müşteri trafiği, JWT'li sipariş, nadir `401`/`404` | — | `observe` |
| `1` | `FLASH_CROWD` | Çok sayıda meşru istemcinin kampanya izdihamı (düşük hata ve düşük tekil IP payı) | — | `observe` |
| `2` | `L7_DOS` | Tek/çok kaynaklı HTTP Flood ve Slowloris (`408`) soket tüketimi | `T1499.002`, `T1499.003` | `rate_limit` / `block_at_gateway` |
| `3` | `BRUTE_FORCE` | `/auth/login` sözlük saldırısı, credential stuffing ve low-and-slow password spray | `T1110.001`, `T1110.003`, `T1110.004` | `block_at_gateway` |
| `4` | `WEB_SCAN` | Dizin fuzzing, OWASP Path Traversal / XSS / SQLi probing ve SQLi taraması | `T1595.002`, `T1595.003`, `T1190` | `block_at_gateway` |
| `5` | `C2_EXFIL` | Düşük jitter periyodik C2 beaconing ve `/orders/export` toplu veri çekişi | `T1071.001`, `T1041` | `isolate` |

---

## 📊 Doğrulanmış Veri Kümesi ve Hold-Out Model Performansı

Veri kümesi, 5 izole Docker konteynerinde **5 gerçek güvenlik/yük aracı (`k6`, `slowhttptest`, `hydra`, `ffuf`, `sqlmap`)** ile Python motorunun 2 tam tur koşulmasından elde edilmiştir:
- **Ham / Etiketli Ağ Geçidi Logu:** `35.177` ham JSON satırı (`34.996` temiz etiketli log).
- **Grup-Dengeli Tensör Kümesi:** `2.071` sekans (`[N, 8, 24]`) → `train.npz` (`1.362`), `val.npz` (`262`), `test.npz` (`447`).
- **Sıfır Grup Sızıntısı (`Zero Group Leakage = True`):** Aynı `(scenario|run_id|ip)` grubu kümeler arasında bölünmemiştir; 4 görülmemiş araç/varyant senaryosu %100 `test.npz` içine izole edilmiştir.

| Değerlendirme Metriği (`test.npz`, N = 447) | Ölçülen Değer |
|---|---|
| **Genel Test Doğruluğu (Accuracy)** | **`%93.96`** *(420 / 447)* |
| **Macro F1-Score** | **`%93.82`** |
| **Meşru Trafik Yanlış Alarm Oranı (FPR on `NORMAL` + `FLASH_CROWD`)** | **`%0.00`** *(0 / 122)* |
| **Çapraz Saldırı Karışması** | **`0`** *(hiçbir saldırı başka bir saldırıya atanmadı)* |
| **Ortalama Çıkarım Gecikmesi (`RTX 4050 GPU`)** | **`0.0391 ms / örnek`** |
| Hold-Out: `scan_sqli_sqlmap` *(`sqlmap`)* | **`%100.0`** *(52 / 52)* |
| Hold-Out: `c2_stealth_exfil` *(`1.6s` periyot)* | **`%93.3`** *(112 / 120)* |
| Hold-Out: `bruteforce_password_spray` *(`low-and-slow`)* | **`%87.8`** *(108 / 123)* |
| Hold-Out: `dos_slowloris_slowhttptest` *(`slowhttptest`)* | **`%86.7`** *(26 / 30)* |

Ayrıntılı metrikler ve hata analizi için [MODEL_EGITIM_RAPORU.md](doc/MODEL_EGITIM_RAPORU.md) ve [VERI_SETI_RAPORU.md](doc/VERI_SETI_RAPORU.md) belgelerine bakabilirsiniz.

---

## 🚀 Hızlı Başlangıç

### 1. Gereksinimler
- **Docker Desktop** (WSL2 / Linux Containers aktif)
- **Python 3.11+** (Model eğitimi ve yerel testler için; GPU opsiyonel)
- **Node.js 18+** (Opsiyonel Next.js kontrol paneli için)

### 2. Çevre Değişkenleri (`.env`)
```bash
cp .env.example .env
```

### 3. Docker Altyapısını Başlatma
```bash
docker compose up --build -d
```
Bu komut `app-net` ağında 6 konteyneri (`nginx-gateway`, `auth-service`, `order-service`, `payment-service`, `defense-agent`, `cyber-simulation`) ayağa kaldırır.

### 4. Kontrol Panelini (Dashboard) Başlatma
Docker konteynerleri ayaktayken Next.js kontrol panelini başlatmak için:
```bash
cd dashboard
npm install
npm run dev
```
Ardından tarayıcıdan `http://localhost:3000` adresini açabilirsiniz. Panel varsayılan olarak `defense-agent` API'sine (`http://localhost:8000`) bağlanır (`NEXT_PUBLIC_API_URL` ile özelleştirilebilir).

Production derlemesiyle başlatmak için:
```bash
cd dashboard
npm install
npm run build && npm run start
```

### 5. Veri Seti Üretimi ve Model Eğitimi
> Not: Temiz veri üretimi sırasında dinamik IP engellemesinin veri toplamayı kesmemesi için `defense-agent` durdurulmalıdır.

```bash
# 1) Tüm YAML senaryolarını doğrula (14/14)
python -m simulation.validator

# 2) Simülasyon konteynerinde 2 turluk tam trafik ve sızıntısız veri üretimi
docker exec cyber-simulation python -m simulation.run_simulation --full --rounds 2 --target http://nginx-gateway:80

# 3) CyberHybridNet modelini eğit ve test raporunu üret
python -m agents.ml.train
```

### 6. Kod Kalitesi, Birim Testleri ve Boru Hattı Doğrulaması
```bash
# Bağımlılıklar
pip install -r agents/requirements.txt -r services/auth_service/requirements.txt -r simulation/requirements.txt
pip install pytest ruff pyjwt

# Linter
ruff check agents tests services simulation

# Birim & entegrasyon testleri (Windows yerel Starlette/TestClient sürüm uyumu yoksa tümü; aksi halde test_auth_service.py hariç)
pytest -v --ignore=tests/test_auth_service.py

# 7 senaryolu uçtan uca ML + Verifier canlı boru hattı doğrulaması
python -m agents.ml.test_live_pipeline
```

---

## 📚 Dokümantasyon Dizini

- **[doc/TRAFIK_VE_SALDIRI_KURGUSU.md](doc/TRAFIK_VE_SALDIRI_KURGUSU.md):** 6 sınıflı L7 taksonomisi, 4 personalı Poisson normal trafik ve 14 hibrit saldırı senaryosu tasarımı.
- **[doc/AJAN_VE_MODEL_KURGUSU.md](doc/AJAN_VE_MODEL_KURGUSU.md):** `CyberHybridNet` mimarisi, `24s` kayan pencere, toplu (`batch`) çıkarım ve `VerifierAgent` kırmızı çizgi denetimi.
- **[doc/VERI_SETI_RAPORU.md](doc/VERI_SETI_RAPORU.md):** Gerçek araç/senaryo log sayıları, grup-dengeli bölme istatistikleri ve fiziksel öznitelik ortalamaları.
- **[doc/MODEL_EGITIM_RAPORU.md](doc/MODEL_EGITIM_RAPORU.md):** İterasyon 1 → İterasyon 2 hata analizi, karışıklık matrisi ve Hold-Out test sonuçları.
- **[simulation/README.md](simulation/README.md):** Trafik ve saldırı simülasyon modülü kullanım kılavuzu.
- **[tez/](tez/):** Bitirme tezi kaynak bölümleri, şekilleri ve derlenmiş tez dosyası (`Bitirme_Tezi_Yasir_Donmez.pdf`).

---

## 📜 Lisans

Bu proje [MIT Lisansı](LICENSE) altında lisanslanmıştır.  
Geliştirici: **Yasir Dönmez (2026)**
