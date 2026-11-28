# Ekler

## Ek- 1: Kurulum ve Çalıştırma Kılavuzu

Projenin yerel ortamda ve Docker Compose altyapısında çalıştırılması için izlenen adımlar aşağıda özetlenmiştir.

**Gereksinimler:**

- Docker Desktop (WSL2 / Linux Containers etkin)
- Python 3.11+ (`PyTorch`, `NumPy`, `FastAPI`, `httpx`, `pydantic`, `PyYAML`, `docker`)
- Node.js 18+ (Next.js 14.2 kontrol paneli için)

**Altyapıyı Başlatma, Veri Üretimi ve Doğrulama Komutları:**

```bash
# 1. Çevre değişkenleri dosyasının hazırlanması
cp .env.example .env

# 2. Altı konteynerli Docker ağının ayağa kaldırılması
docker compose up --build -d

# 3. YAML senaryo şemalarının doğrulanması (14/14)
python -m simulation.validator

# 4. Tam trafik simülasyonu ve sızıntısız veri kümesi üretimi
# (Temiz veri toplama süresince defense-agent durdurulmalıdır)
docker exec cyber-simulation python -m simulation.run_simulation --full --rounds 2 --target http://nginx-gateway:80

# 5. CyberHybridNet modelinin eğitilmesi ve test raporunun üretilmesi
python -m agents.ml.train

# 6. Statik kod analizi, birim testler ve canlı boru hattı doğrulaması
ruff check agents tests services simulation
python -m pytest -v --ignore=tests/test_auth_service.py
python -m agents.ml.test_live_pipeline

# 7. Web kontrol panelinin başlatılması (http://localhost:3000)
cd dashboard
npm install
npm run dev
```

## Ek- 2: Örnek Senaryo Yapılandırma Dosyası (YAML)

Aşağıda, C2 periyodik haberleşme ve `/orders/export` veri sızdırma senaryosunu tanımlayan `simulation/scenarios/c2_beaconing_exfil.yaml` dosyası örnek olarak verilmiştir.

```yaml
name: "c2_beaconing_exfil"
description: "Düşük jitter periyodik C2 haberleşmesi (0.8s) ve /orders/export üzerinden toplu veri sızdırma"
category: "C2_EXFIL"
duration_seconds: 24
seed: 401
target:
  endpoint: "/orders"
  method: "GET"
driver:
  type: "python_custom"
  variant: "c2_exfil"
  concurrency: 14
  tool_args:
    beacon_interval_sec: 0.90
    beacon_interval_spread: 0.25
    exfil_every_n: 3
client:
  ip_pool:
    - "172.28.0.50"
    - "172.28.0.51"
    - "172.28.0.52"
    - "172.28.0.53"
    - "172.28.0.54"
    - "172.28.0.55"
    - "172.28.0.56"
    - "172.28.0.57"
    - "172.28.0.58"
    - "172.28.0.59"
    - "172.28.0.60"
    - "172.28.0.61"
    - "172.28.0.62"
    - "172.28.0.63"
  ip_mode: "distributed"
metadata:
  mitre: "T1071.001, T1041"
  attack_vector: "Periodic C2 Beaconing + Bulk Order Export Exfiltration"
```

## Ek- 3: Savunma Ajanı REST API Uç Noktaları

Tablo E3.1'de `defense-agent` FastAPI servisi (`agents/main.py`) tarafından sunulan tüm HTTP uç noktaları listelenmektedir.

Tablo E3.1. `defense-agent` FastAPI servisi REST API uç noktaları

| Metot | Uç Nokta | İşlev ve Döndürülen Veri |
|---|---|---|
| `GET` | `/health` | Savunma ajanı sağlık kontrolü (`{"service": "defense-agent", "status": "healthy"}`) |
| `GET` | `/api/dashboard/stats` | Son 3 sn pencere özeti ve son 60 pencerenin trafik geçmişi |
| `GET` | `/api/dashboard/cycles` | Son 30 otonom döngü kaydı (`CycleRecord`), toplam döngü sayısı ve ajan meşguliyet durumu |
| `GET` | `/api/dashboard/scratchpad` | Ajanların son 50 günlük/düşünce kaydı (`ScratchpadEntry`) |
| `GET` | `/api/dashboard/events` | Güvenlik olay kayıtları, aktif IP karantinaları ve aktif hız sınırlamaları |
| `GET` | `/api/dashboard/topology` | Mikroservis sağlık durumları, aktif engelli IP ve hız sınırı sayıları ile son 10 kırmızı çizgi vetosu |
| `GET` | `/api/dashboard/model-report` | `agents/ml/weights/training_report.json` çevrimdışı eğitim ve test raporu |
| `POST` | `/api/simulation/attack` | `attack_type` ve `duration` parametreleriyle `cyber-simulation` üzerinde senaryo tetikleme |
| `POST` | `/api/simulation/reset` | Sistem durumunu, gözlemci tamponunu ve tüm Ağ Geçidi engelleme/hız sınırı kurallarını sıfırlama (`/api/dashboard/reset` ile eşdeğer) |
