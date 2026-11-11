# 05. Çalıştırma, Test ve Jüri Demo Kılavuzu

## 1. Kurulum ve Çalıştırma Komutları

Proje; Docker, Python 3.11 ve Node.js ortamlarında çalışacak şekilde tasarlanmıştır. Dosyalarda (`README.md`, `package.json`, `docker-compose.yml`) tanımlı olan çalıştırma komutları aşağıdadır:

### A. Ortam Hazırlığı ve Konfigürasyon
Terminalde proje kök dizinine gidin ve ortam değişkeni şablonunu kopyalayın:
```bash
cp .env.example .env
```

### B. Tüm Altyapıyı Docker ile Başlatma
Nginx ağ geçidini, tüm mikroservisleri, savunma ajanını ve simülasyon ortamını tek komutla ayağa kaldırın:
```bash
docker compose up --build -d
```
*Bu komutla 7 adet izole konteyner (`nginx-gateway`, `auth-service`, `order-service`, `payment-service`, `payment-backup`, `defense-agent`, `cyber-simulation-v2`) `app-net` ağında çalışmaya başlar (`cyber-simulation-v2` arka planda 5-persona meşru müşteri trafiğini akıtırken aynı zamanda web panelinden tetiklenen saldırı araçlarını da koşturur).*

### C. Web Kontrol Panelini (Dashboard) Başlatma
Yeni bir terminal açın ve Next.js tabanlı arayüzü başlatın:
```bash
cd dashboard
npm install
npm run build
npm start
```
*(Geliştirme modunda anlık izleme için `npm run dev` komutu da kullanılabilir).*
* Tarayıcınızda **`http://localhost:3000`** adresine gidin.

### D. Otomatik Testleri Çalıştırma
Sistemin tüm birim ve entegrasyon testlerini koşturmak için:
```bash
# PowerShell ortamında:
$env:PYTHONPATH="."
pytest -q

# Linux / Bash ortamında:
PYTHONPATH=. pytest -q
```
*(Not: 31 kritik birim ve entegrasyon testinin tamamının hatasız geçtiği doğrulanır).*

### E. Yapay Zeka Modelini Canlı Doğrulama
CyberHybridNet derin öğrenme boru hattını 7 kritik senaryoda doğrudan test etmek için:
```bash
python agents/ml/test_live_pipeline.py
```

### F. Simülasyon ve Veri Seti Üretim Hattı (Opsiyonel / Geliştirici)
Simülasyon motorunu ve veri hattını baştan koşturmak veya yeni veri toplamak için:
```bash
# Hızlı duman testi (tüm senaryoları kısa süreyle koşturur ve veri üretir):
python simulation/v2/run_simulation.py --quick

# Tam ölçekli veri seti üretimi:
python simulation/v2/run_simulation.py --full

# Derin öğrenme modelini yeni toplanan veriyle eğitmek:
python agents/ml/train.py --epochs 25
```

---

## 2. Simülasyon ve Test API Uç Noktaları

Saldırı ve arıza testleri, `defense-agent` konteyneri üzerindeki REST API uç noktaları veya web panelindeki butonlar aracılığıyla tetiklenir:

### A. Siber Saldırı Tetikleme Uç Noktası
* **URL:** `POST http://localhost:8000/api/simulation/attack`
* **Parametreler (Query veya JSON):**
  * `attack_type`: `dos` | `bruteforce` | `scan` | `flash_crowd` | `malware`
  * `duration`: Test süresi (saniye, varsayılan: 6)
  * `rps`: Saniye başına istek sayısı (varsayılan: 60)
* **İşlevi:** `cyber-simulation-v2` konteyneri içinde ilgili YAML senaryosunu (`simulation/v2/scenarios/`) gerçek araç ikilileriyle (`k6`, `ffuf`, `hydra`, `slowhttptest`, `sqlmap`) tetikler.

### B. Kaos ve Arıza Enjeksiyon Uç Noktası
* **URL:** `POST http://localhost:8000/api/simulation/chaos`
* **Parametreler:**
  * `mode`: `fail` (Ödeme servisine 500 hatası verdirir) | `recover` (Normale döndürür) | `latency` (Yapay gecikme ekler)

### C. Sistem Durumunu Sıfırlama Uç Noktası
* **URL:** `POST http://localhost:8000/api/dashboard/reset`
* **İşlevi:** Nginx üzerindeki tüm dinamik blokları kaldırır, karantina listesini temizler ve log okuma imlecini güncel zamana çeker.

### D. Canlı Telemetri Akışı Uç Noktası
* **URL:** `GET http://localhost:8000/api/stream/telemetry`
* **İşlevi:** Server-Sent Events (SSE) protokolüyle her 3 saniyede bir frontend'e anlık Softmax sınıf olasılıklarını, 8 zaman adımı dikkat (attention) ağırlıklarını, çıkarılan 10 boyutlu öznitelikleri ve güvenlik denetçisi (Guardrails) kontrollerini canlı olarak aktarır.

---

## 3. Jüri Sunumu İçin Adım Adım Örnek Demo Akışı

Jüri veya danışman sunumunda projeyi etkili ve net bir şekilde sergilemek için önerilen sunum akışı:

### Adım 1: Açılış ve Canlı Sistemin Tanıtımı
* Tarayıcıda `http://localhost:3000` adresini açın.
* **Ne Anlatılır?** 
  * "Ekranın solunda mikroservislerin anlık sağlık durumunu gösteren ağ topolojisini görüyoruz. Sistemin zemininde `cyber-simulation-v2` simülasyon konteyneri 5 farklı kullanıcı personasıyla (hızlı alıcı, kararsız gezgin, API istemcisi vb.) gerçekçi meşru müşteri trafiği akıtmaktadır. Sağ taraftaki **Canlı Telemetri Paneli** (`LiveTelemetryStream`) üzerinde modelin anlık Softmax olasılık dağılımı, 8 zaman adımlı dikkat ağırlıkları, çıkarılan 10 boyutlu öznitelikler ve güvenlik denetçisi (Guardrails) kuralları saniye saniye izlenmektedir. Teşhisin NORMAL ve eylemin 'observe' (izlemede kal) olduğu görülmektedir."

### Adım 2: Kaba Kuvvet (Brute-Force) Saldırısı ve IP Bloklama
* Web panelinden **"Brute-Force Başlat"** butonuna tıklayın.
* **Ne Görülür?** 
  * Saldırgan IP'nin `/auth/login` uç noktasına peş peşe yetkisiz giriş denemeleri yaptığı ve HTTP 401 hatalarının yükseldiği görülür.
* **Ne Anlatılır?**
  * "Saldırgan sahte kullanıcı adlarıyla şifre kırmaya çalıştı. CyberHybridNet modeli durum kodlarındaki bozulmayı ve 401 oranını yakalayarak anında BRUTEFORCE teşhisi koydu. Güvenlik Denetçisi (`agents/security.py`) hedef IP'nin korumalı altyapıda olmadığını allowlist ile teyit etti. Nginx Gateway seviyesinde dinamik kural yazılarak saldırgan IP 403 Forbidden ile engellendi."

### Adım 3: Hizmet Engelleme (L7 DoS) Saldırısı ve Trafiğin Yatıştırılması
* Panelden **"DoS Saldırısı Başlat"** butonuna tıklayın.
* **Ne Görülür?**
  * İstek hızı grafiğinde (RPS) ani ve devasa bir tepe dalgası oluşur.
* **Ne Anlatılır?**
  * "Tek bir IP adresinden sunucu kaynaklarını tüketmeye yönelik dalgalı bir istek seli gönderildi. Model, küresel trafik payının tek bir IP'de toplandığını ve tepe hızını tespit ederek DOS teşhisi koydu. Nginx kapısında IP engellendi ve grafik saniyeler içinde tekrar normal seviyesine indi."

### Adım 4: Meşru İzdiham (Flash Crowd) ve Masum Müşteriyi Koruma
* Panelden **"Flash Crowd (İzdiham) Başlat"** butonuna tıklayın.
* **Ne Görülür?**
  * İstek hızı DoS saldırısındaki gibi aniden fırlar; ancak sistem **0 IP engeller** (hiçbir müşteriyi yasaklamaz).
* **Ne Anlatılır?**
  * "Bu senaryo projemizin en kritik ayrım noktasıdır. Klasik güvenlik duvarları yüksek trafiği DoS zannedip müşterileri engeller. Ancak bizim sistemimiz tekil IP sayısının çokluğuna ve hata oranının sıfır olduğuna bakarak bunun bir kampanya izdihamı olduğunu anladı. Denetçi engelleme teklifini veto etti ve masum müşterilerin alışverişine kesintisiz izin verildi."

### Adım 5: OWASP Dizin ve Zafiyet Keşif Taraması (Scanning)
* Panelden **"Zafiyet Taraması Başlat"** butonuna tıklayın.
* **Ne Görülür?**
  * Peş peşe 404 Not Found hataları ve tekil yol oranında artış görülür.
* **Ne Anlatılır?**
  * "Saldırgan `/.env`, `/.git` gibi gizli konfigürasyon dosyalarını aradı. Yüksek 404 oranı ve tekil yollar üzerinden durum SCANNING olarak sınıflandırıldı ve saldırgan ağ geçidinde izole edildi."

### Adım 6: Kendi Kendini İyileştirme (Self-Healing Failover ve Failback)
* Panelden **"Ödemeyi Çökert"** butonuna basın (`chaos/fail`).
* **Ne Görülür?**
  * Birincil ödeme servisi kırmızıya döner (500 hatası). Sürekli çalışan savunma işçisi (`continuous_defense_worker`) 3 saniyelik periyodunda arızayı anında yakalar. Sipariş servisine rota değiştirme talimatı verir ve ağ topolojisinde `payment-backup` (Sıcak Yedek) kasası devreye girer.
* **Ne Anlatılır?**
  * "Ana ödeme kasası arızalandığında sistem insan müdahalesi beklemedi. Sipariş servisine anında rota değiştirme talimatı vererek trafiği hazır bekleyen sıcak yedek kasaya aktardı; böylece müşteriler sipariş vermeye kesintisiz devam edebildi."
* Panelden **"Ödemeyi Kurtar"** butonuna basın (`chaos/recover`).
* **Ne Görülür?**
  * Ana servis düzelir; sistem 3 başarılı sağlık kontrolü saydıktan sonra trafiği sessizce tekrar ana kasaya geri döndürür (failback).
