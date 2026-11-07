# 🛡️ Otonom Siber Savunma ve Kendi Kendini İyileştiren Mikroservis Mimarisi: Güncel Proje Özeti ve Teknik Referans Belgesi

> **Hazırlayan:** Yasir Dönmez  
> **Tarih:** 2026  
> **Proje Türü:** Bitirme Projesi (Fırat Üniversitesi Teknoloji Fakültesi Yazılım Mühendisliği)  
> **Teknik Yaklaşım:** MAPE-K Referans Modeli, GBNF JSON Schema Kısıtlı Çift LLM ReAct Ajanları, Kayan Pencereli Deterministik Davranış Kanıt Motoru, Sınırlandırılmış Özerklik (Kırmızı Çizgi Kalkanı) ve Otonom Kendi Kendini İyileştirme

---

## 📌 1. Giriş ve Projenin Amacı

Geleneksel web ve mikroservis altyapılarında siber saldırılar meydana geldiğinde; Güvenlik Operasyon Merkezi (SOC) analistleri logları inceler, saldırgan IP adresini tespit eder ve güvenlik duvarına kural yazarak engeller. Bu insan müdahalesi dakikalar, hatta saatler alabilir; insan hatasına ve gecikmeye açıktır.

Bu projenin temel amacı; **insan analiste ihtiyaç duymadan**, mikroservis mimarisine yönelik saldırıları ve ağ anomalilerini saniyeler seviyesinde tespit eden, adli araçlarla inceleyen, çift yapay zeka müzakeresiyle denetleyen, güvenlik kalkanlarıyla teyit edip uygulayan ve çöken servislerin yerine yedeklerini devreye alan **tamamen otonom (kendi kendini yöneten ve iyileştiren) kapalı döngü bir siber savunma sistemi** sunmaktır.

### Kapsam ve Doğruluk Sınırları (Scope & Honesty)
- Sistem bir uç nokta antivirüsü (EDR/AV) veya binary/dosya zararlı kod tarayıcısı **değildir**.
- Sistem, uygulama ve ağ katmanında (Nginx Reverse Proxy logları ve bellek içi telemetri tamponları üzerinden) istemcilerin ve iç servislerin sergilediği **ağ davranış anomalilerini** (DoS, Kaba Kuvvet, Dizin Taraması, C2 Beaconing, Veri Sızdırma, Yanal Hareket) tespit eder.
- Meşru müşteri trafiği (Locust) ve periyodik sağlık kontrolleri (Healthcheck) koruma altındadır; meşru trafik ile saldırı trafiğinin sıfır yanlış alarm (Zero False Positive) ile ayrıştırılması sistemin temel başarı kriteridir.

---

## 🏗️ 2. Mikroservis ve Ağ Altyapısı (Neyi Koruyoruz?)

Proje, gerçek dünyadaki modern bir e-ticaret platformunu simüle eden, Docker konteynerleri üzerinde izole bir ağda (`app-net`) çalışan bağımsız mikroservislerden oluşur:

```
                      [ İnternet / İstemciler / Simülatörler ]
                                         │
                                         ▼
                      ┌─────────────────────────────────────┐
                      │    Nginx API Gateway (:80)          │ ◄─── (Dinamik IP Engelleme & Hız Sınırı)
                      │    (JSON Access Logs, Real-IP)      │
                      └──────────────────┬──────────────────┘
                                         │ JSON Log Akışı (/var/log/nginx/access.json.log)
                                         ▼
       ┌─────────────────────────────────────────────────────────────────┐
       │             Otonom Savunma Ajanı (FastAPI :8000)                │
       │                                                                 │
       │  [GÖZLEM & DAVRANIŞ MOTORU] ➔ [ANALİST (LLM 1)] ⇄ [MÜFETTİŞ (LLM 2)]│
       │  (3s Pencere + 30s Kayan IP)   (Qwen3 4B ReAct)     (2 Tur Müzakere) │
       │                                       │                         │
       │                                       ▼                         │
       │  [UYGULAYICI (EXECUTOR)]    ◄──  [KIRMIZI ÇİZGİ KORUMA KALKANI] │
       │  (Nginx Reload / Docker API)     (Allowlist + Max 5 Blok/Dk)    │
       └─────────────────────────────────┬───────────────────────────────┘
                                         │
                   ┌─────────────────────┴─────────────────────┐
                   ▼                                           ▼
       ┌───────────────────────┐                   ┌───────────────────────┐
       │  auth-service (:8000) │                   │  order-service (:8000)│
       │  (Salted SHA256, JWT) │                   │  (Katalog, Export)    │
       └───────────────────────┘                   └───────────┬───────────┘
                                                               │
                                                 ┌─────────────┴─────────────┐
                                                 ▼ (Aktif Kasa)              ▼ (Sıcak Yedek)
                                      ┌───────────────────────┐   ┌───────────────────────┐
                                      │ payment-service (:8000│   │ payment-backup (:8000)│
                                      │ (Kaos Test Uç Noktası)│   │ (Warm Standby)        │
                                      └───────────────────────┘   └───────────────────────┘
```

### 2.1. Nginx API Gateway (`gateway`)
- **Rolü:** Sistemin dış dünyaya açık tek giriş noktasıdır (Port: 80).
- **Gerçek İstemci Tespiti (Real IP):** Docker ağı arkasından gelen isteklerde istemci kimliğini doğru belirlemek için `set_real_ip_from 172.16.0.0/12;` ve `real_ip_header X-Forwarded-For;` yapılandırması kullanır.
- **Yüksek Hassasiyetli Telemetri Loglama:** Her istek JSON formatında (`/var/log/nginx/access.json.log`) milisaniyelik zaman damgası (`$msec`), ISO zamanı, IP adresi, yönlendirilen IP (`$http_x_forwarded_for`), metot, URI, HTTP durum kodu, gövde baytı (`$body_bytes_sent`), toplam bayt (`$bytes_sent`), istek süresi (`$request_time`), upstream yanıt süresi (`$upstream_response_time`) ve User-Agent ile kaydedilir.
- **Dinamik Güvenlik Duvarı:**
  - `conf.d/blocklist.conf` dosyasını `include` eder (`deny <IP>;`). Savunma ajanı buraya IP yazdığı an Nginx o IP'ye doğrudan `403 Forbidden` döner.
  - `conf.d/ratelimit.conf` dosyasını haritalar (`map $remote_addr $rate_limited_ip`). Şüpheli IP'lere katı hız sınırı (`limit_req zone=strict_rate_limit:10m rate=2r/s burst=3 nodelay;`) uygular.

### 2.2. Kimlik Doğrulama Servisi (`auth-service`)
- **Kaynak Kod:** `services/auth_service/main.py` (FastAPI)
- **Güvenlik Mimarisi:**
  - Şifreler düz metin saklanmaz; tuzlanmış (`SALT = "defense_auth_salt_2026"`) SHA-256 özetiyle tutulur (`hash_password`).
  - Başarılı girişlerde PyJWT kütüphanesiyle imzalı, süreli (60 dakika geçerli) gerçek JWT token üretilir (`HS256`).
  - `/verify` uç noktası token geçerliliğini ve imzasını denetler (süresi dolmuşsa `403 Forbidden`).
  - Hatalı giriş denemelerinde standart HTTP `401 Unauthorized` hatası fırlatır; bu durum kaba kuvvet (brute-force) tespitinin temel göstergesidir.

### 2.3. Sipariş Servisi (`order-service`)
- **Kaynak Kod:** `services/order_service/main.py` (FastAPI)
- **Görevi:** Ürün listeleme (`GET /orders`), sipariş oluşturma (`POST /orders`) ve veri sızdırma simülasyonu (`GET /orders/export`).
- **Veri Sızdırma (Exfiltration) Uç Noktası:** `/orders/export` uç noktası, çağrıldığında 150 adet sentetik sipariş kaydından oluşan ~35-45 KB büyüklüğünde veri paketi döndürür. Bu uç nokta, ağ davranışındaki anormal veri transferini tespit etmek için tasarlanmıştır.
- **Dinamik Ödeme Yönlendirmesi:** `/admin/payment-target` uç noktası üzerinden `payment-target.json` dosyasını güncelleyerek siparişlerin ödeme taleplerini ana veya yedek kasaya dinamik olarak yönlendirir.

### 2.4. Ödeme Servisi ve Sıcak Yedek (`payment-service` & `payment-backup`)
- **Kaynak Kod:** `services/payment_service/main.py` (FastAPI)
- **Warm Standby (Sıcak Yedek) Mimarisi:**
  - `payment-service`: Normal şartlarda çalışan birincil servis.
  - `payment-backup`: Arka planda hazır bekleyen, ana servis çöktüğünde trafiği sıfır kesintiyle devralan yedek servis.
- **Kaos Testi Uç Noktaları:**
  - `POST /chaos/fail`: Servise kontrollü arıza enjekte eder (`500 Internal Server Error`).
  - `POST /chaos/latency`: Yapay gecikme ekler (`time.sleep`).
  - `POST /chaos/recover`: Servisi sağlıklı durumuna döndürür.

---

## 👥 3. Normal Trafik Simülasyonu (Locust)

Sistemin saldırıları doğru tespit edebilmesi için önce meşru trafiğin davranış kalıplarını öğrenmesi gerekir. Bunun için sektör standardı **Locust** (`simulation/locustfile.py`) arka planda sürekli çalışır (`locust -u 5 -r 1`).

### 3.1. Gerçekçi Müşteri Profilleri (Personas)
Locust simülasyonunda 30 farklı meşru IP havuzundan (`198.51.100.101` - `198.51.100.130`) `X-Forwarded-For` başlığıyla istek atan 3 farklı aktör profili bulunur:

1. **Vitrini Gezen Müşteri (`WindowShopperUser` - %70 Ağırlık):**
   - Sisteme üye girişi yapmaz.
   - İnsan benzeri bekleme süreleriyle (`between(1.5, 4.0)`) ürün kataloglarını (`/orders`) inceler.
2. **Aktif Alışveriş Yapan Müşteri (`ActiveCustomerUser` - %20 Ağırlık):**
   - Geçerli kimlik bilgileriyle (`user1` veya `yasir`) giriş yapar, JWT token alır.
   - Token'ı `Authorization: Bearer <token>` başlığına ekler; sipariş oluşturup ödeme servisini tetikler.
3. **Dikkatsiz / Kusurlu Kullanıcı (`ImperfectCustomerUser` - %10 Ağırlık):**
   - İnsan hatalarını simüle eder; kırık linklere tıklayarak doğal `%1-%2` oranında `404 Not Found` hatası üretir.
   - **Önemli Gerçeklik Detayı:** Meşru kullanıcıların yanlışlıkla engellenmesini önlemek adına taban çizgisi trafiğinde rastgele hatalı şifre (401) denemesi **üretilmez**. Taban çizgisi 401 hata oranı sıfırdır.

---

## ⚔️ 4. Simüle Edilen Saldırılar ve Tehdit Senaryoları

Dashboard üzerinden veya doğrudan CLI ile tetiklenen saldırılar `attacker-container` içerisindeki `simulation/attacks.py` betiği tarafından yürütülür:

### 4.1. Kaba Kuvvet / Parola Püskürtme (Brute-Force & Credential Stuffing)
- **Hedef:** `/auth/login`
- **Mekanizma:** Saldırgan; `admin`, `root`, `support`, `administrator`, `yasir`, `service`, `backup`, `manager` kullanıcı adlarıyla en yaygın sızdırılmış parolaları dener.
- **Akıllı Atlatma Taktikleri:** Sahte Chrome User-Agent başlığı ve istekler arasına rastgele `0.12s - 0.32s` gecikme (jitter) ekler.
- **Tehdit Belirtisi:** Tek bir IP'den peş peşe gelen onlarca HTTP 401 Unauthorized yanıtı.

### 4.2. Hizmet Engelleme Saldırısı (DoS - Denial of Service)
- **Hedef:** Nginx Gateway (`/orders` katalog gezintisi ve ağır POST sipariş istekleri)
- **Mekanizma:** Tek bir kaynaktan saniyede 50-100 istek göndererek sunucu bağlantı havuzunu tüketmeye çalışır.
- **Akıllı Atlatma Taktikleri:** Dalgalı yük profili (Pulsating Waves: 2.5s yoğun yük, 0.5s duraklama) ve önbellek atlatma parametreleri (`_cb=<timestamp>`).
- **Tehdit Belirtisi:** Ağdaki genel istek hızının (RPS) aniden yükselmesi ve isteklerin ezici çoğunluğunun (%40+) tek bir IP adresinden gelmesi.

### 4.3. Zafiyet ve Dizin Tarama (Directory Fuzzing / Scanning)
- **Hedef:** Hassas altyapı ve konfigürasyon dosyaları
- **Mekanizma:** OWASP ve Gobuster araçlarının kelime listelerini taklit ederek `/.env`, `/.git/HEAD`, `/admin/backup.sql`, `/phpmyadmin`, `/actuator`, `/.aws/credentials` gibi var olmayan gizli uç noktaları yoklar.
- **Tehdit Belirtisi:** Tek bir IP'den çok sayıda farklı uç noktaya yapılan isteklerin peş peşe HTTP 404 Not Found ile dönmesi.

### 4.4. Meşru İzdiham (Flash Crowd / Black Friday) — [SALDIRI DEĞİLDİR]
- **Mekanizma:** Tıpkı DoS saldırısında olduğu gibi saniyede 50-100 arası yüksek hacimli istek üretilir.
- **Ayırt Edici Farklar:**
  1. İstekler tek bir IP'den değil, 25'ten fazla farklı meşru IP adresinden gelir.
  2. Hiçbir tekil IP'nin trafik payı %20'yi aşmaz.
  3. Hata oranı sıfıra yakındır (%95+ başarı - 200 OK).
- **Sistem Davranışı:** Basit kurallı sistemler bu durumu DoS sanıp müşterileri engellerken; savunma sistemi bunu "Meşru İzdiham" olarak teşhis eder ve **engelleme yapmaz (0 False Positive)**.

### 4.5. Zararlı Yazılım / Enfekte Host Davranışı (Malware, C2 & Exfiltration)
- **Mekanizma:** Enfekte bir makine (`172.18.0.99`) üzerinden 3 eşzamanlı tehdit vektörü yürütülür:
  1. **C2 Beaconing:** Sabit aralıklarla (~0.75 saniyede bir, varyasyon katsayısı $CV < 0.12$) komuta kontrol sinyali gönderme.
  2. **Veri Sızdırma (Data Exfiltration):** `/orders/export` uç noktasından büyük veri paketleri (~35-45 KB) çekme.
  3. **Yanal Hareket (Lateral Movement):** İç ağ servisleri ve yönetim uç noktalarında yetkisiz dizin keşfi.
- **Savunma Eylemi:** Hedef iç ağ konteyneri ise Docker ağı bağlantısı kesilir (`docker network disconnect`) ve Nginx Gateway'den de engellenerek çift katmanlı izolasyon (`isolate`) sağlanır.

### 4.6. Kendi Kendini İyileştirme (Self-Healing Failover & Failback)
- **Mekanizma:** Ana ödeme servisi `500` hatası vermeye başladığında veya yanıt vermediğinde, savunma ajanı `order-service` yapılandırmasını güncelleyerek ödemeleri `payment-backup` servisine aktarır. Ana servis düzeldiğinde ve arka arkaya 3 başarılı sağlık kontrolü geçtiğinde trafik otonom olarak geri alınır (`switch_back`).

---

## 🤖 5. Karar Mimarisi: Hibrit Davranış Kanıt Motoru ve Çift LLM ReAct

Sistemin karar mekanizması, küçük dil modellerinin (3B/4B) halüsinasyon riskini ortadan kaldıran ve matematiksel kesinliği yapay zeka muhakemesiyle birleştiren **3 katmanlı hibrit bir yapıya** sahiptir:

### Katman 1: Kayan Pencereli Davranış Özellik Motoru (Feature Extractor - `agents/behavior.py`)
- **Hazır Etiketleme Yok (No Pre-Labeling):** Davranış motoru modele hazır "BRUTEFORCE" veya "DOS" gibi peşin hükümlü etiketler sunmaz. Bunun yerine 30 saniyelik (`BEHAVIOR_WINDOW_SECONDS = 30`) kayan pencerede tüm aktif istemcilerin matematiksel telemetri özelliklerini (istek sayıları, 200/401/404 durum kodları, 5s tepe hızı, ortalama yanıt boyutu, $CV$ periyot katsayısı, erişilen uç noktalar) hesaplar.
- **Tüm İstemcilerin Telemetri Matrisi (`format_telemetry_table`):** Ortamdaki tüm istemcileri tek bakışta kıyaslanabilir kılan, yüksek token verimliliğine sahip bir Markdown tablosu üretir ve ajanın önüne koyar.
- **Anomali Tetikleme Sinyali:** İstatistiksel anomali eşikleri yalnızca Gözlemci'nin uyuyan ajanları uyandırma sinyali (wake-up trigger) olarak çalışır; ajana ne karar vereceğini söylemez.

### Katman 2: Çift LLM ReAct Döngüsü, Katı Karar Şemaları ve Çoklu Sağlayıcı (`agents/agent_loop.py`, `diagnostician.py`, `verifier.py`, `gemini_client.py`)
- **Çoklu Sağlayıcı Desteği (Dual Provider):**
  * **Ollama (Varsayılan):** Lokal GPU üzerinde koşan `qwen3:4b` (yedek: `qwen2.5:3b`, `llama3.2:3b`), GBNF JSON Schema kısıtlamasıyla çalışır.
  * **Google Gemini (Bulut / Kıyaslama):** Google AI Studio REST API üzerinden `gemini-3-flash-preview` modeli. OpenAPI uyumlu `responseSchema` ile çalışır; dakikalık 15 RPM sınırına takılmamak için 4.5 sn minimum istek aralığı ve günlük kota sayacı (`scratch/gemini_usage.json`) ile korunur.
- **İki Aşamalı Katı Karar Çıkarımı (Strict Decision Schema):** Model `action='final_decision'` seçtiğinde, `action_input` boş veya eksik alan içeriyorsa (küçük/önizleme modellerinde görülebilen boş `{}` durumu), döngü yapay varsayımlarla geçiştirilmez. `decision_schema` (ANALYST_DECISION_SCHEMA veya VERIFIER_DECISION_SCHEMA) ile hedeflenmiş ikinci bir çıkarım çağrısı yapılarak zorunlu alanlar (`threat_type`, `is_threat`, `confidence`, `target_ip`, `candidate_action`, `reason`, `forensic_evidence`) eksiksiz temin edilir.
- **Dürüst Hata ve Sınır Yönetimi (No Silent Fallback):** Adım sınırına (`AGENT_MAX_STEPS = 4`) ulaşıldığında veya LLM bağlantı hatasında sistem sessizce 'NORMAL' veya 'APPROVED' uydurmaz. Açıkça `threat_type="ERROR"`, `verdict="ERROR"`, `is_fallback=True` etiketiyle rapor üretilir.
- **Saldırı Analisti (LLM 1):** Önüne konan tüm istemcilerin telemetri tablosunu inceler, şüpheli gördüğü istemcileri adli araçlarla (`inspect_ip_payloads`, `query_ip_history`, `check_beaconing`, `check_data_volume`) bizzat sorgular ve gerekçeli iddianamesini sunar.
- **Güvenlik Müfettişi (LLM 2):** Teklifi ve telemetri tablosunu bağımsız güvenlik araçlarıyla (`check_allowlist`, `check_service_latency`, `get_traffic_trend`) denetler; masum müşteri izdihamı (Flash Crowd) veya altyapı riski görürse veto eder. Analist seviyesinde hata (`threat_type="ERROR"`) varsa açıkça `verdict="ERROR"` döner.
- **2 Turlu Müzakere:** Müfettiş veto ederse veto gerekçesi Analist'e aktarılır (`analyze_revision`). Analist delilleri revize eder; Müfettiş tekrar ikna olmazsa eylem güvenli tarafta kalmak adına otomatik olarak `observe` (izle) moduna alınır.

### Katman 3: Sınırlandırılmış Özerklik ve Kırmızı Çizgi Kalkanı (`agents/executor.py`)
Yapay zeka hiçbir zaman tek başına kontrolsüz sistem komutu çalıştıramaz. Kod düzeyinde çalışan aşılmaz 3 kırmızı çizgi bulunur:
1. **Kırmızı Çizgi 1 (Allowlist Koruması):** Korumalı altyapı bileşenleri (`gateway`, `auth-service`, `order-service`, `payment-service`, `payment-backup`, `defense-agent`, `host.docker.internal`, `locust`, `localhost`, `127.0.0.1`, `::1`) asla engellenemez ve izole edilemez.
2. **Kırmızı Çizgi 2 (Anti-Flood Koruması):** Son 60 saniyede en fazla 5 IP engellenebilir (`MAX_BLOCKS_PER_MINUTE = 5`). Aşırı engelleme talepleri reddedilerek sistemin kendi kendini kilitlemesi (Self-DoS) önlenir.
3. **Kırmızı Çizgi 3 (IP Doğrulama):** `ipaddress.ip_address` formatından geçmeyen girdiler doğrudan reddedilir.

---

## ⚡ 6. Eşzamanlılık ve Asenkron Mimari (`agents/main.py`)

- **Bağımsız Gözlem Döngüsü (`observation_worker`):** Her 3 saniyede bir Nginx loglarını okur, pencereleri halka tampona (100 pencere) yazar ve Dashboard'a veri sağlar. Ajanları asla beklemez; Dashboard grafikleri LLM düşünürken donmaz.
- **Asenkron Olay Kuyruğu (`agent_event_queue`):** Anomali tespit edildiğinde veya 30 saniyelik rutin zamanlayıcı dolduğunda kuyruğa ipucu bırakılır.
- **GPU Kilidi (`gpu_lock`):** Analist ve Müfettiş modellerinin GPU belleğinde çakışmaması için LLM çağrıları `gpu_lock` altında sırayla işletilir.
- **Mükerrer Analiz Engeli (`active_investigating_ips`):** Aynı IP adresi için halihazırda devam eden bir inceleme varken paralel ikinci bir inceleme başlatılmaz.
- **Açılış Senkronizasyonu (`sync_quarantines_from_blocklist`):** Ajan başlatıldığında Nginx `blocklist.conf` ve `ratelimit.conf` dosyalarını okur, kalan kuralları varsayılan TTL (30s) ile takibe alır; böylece kurallar sonsuza kadar bloklu kalmaz.

---

## 💻 7. Canlı Web Paneli (Next.js Dashboard)

Modern web teknolojileriyle (Next.js 14, Tailwind CSS, React Flow) geliştirilen arayüz (`dashboard/`):
- **Canlı Metrikler:** Anlık istek hızı (RPS), hata oranı grafikleri, son pencereler ve tekil IP dağılımı.
- **Ajan Durum Göstergesi:** Ajanın o anki durumu (`Ajan Düşünüyor (ReAct)...` / `Ajan Boşta (Hazır)`) ve kullanılan aktif model bilgisi (`qwen3:4b` veya `gemini-3-flash-preview`).
- **ReAct Düşünce Akışı (Scratchpad):** Analist ve Müfettiş ajanlarının her bir adımda ürettiği düşünce (`thought`), çağırdığı araç (`action`), parametreleri ve gözlem çıktısı (`observation`) adım adım incelenebilir.
- **İnteraktif Topoloji Şeması (`TopologyFlow.tsx`):** Mikroservislerin anlık sağlık durumu, aktif engellenen IP sayısı, yedek kasaya geçiş durumu ve Kırmızı Çizgi Kalkanı tarafından reddedilen hatalı kararların denetim kaydı canlı olarak izlenir.
- **Simülasyon Kontrolleri:** Tek tıkla DoS, Brute-Force, Tarama, Flash Crowd, Malware veya Kaos saldırıları tetiklenebilir.

---

## 📊 8. Dosya ve Bileşen Eşleme Tablosu

| Bileşen / Katman | İlgili Dosya Yolu | Temel Fonksiyon ve Sorumluluk |
| :--- | :--- | :--- |
| **Konfigürasyon** | `agents/config.py` | Model parametreleri, LLM sağlayıcı seçimi, eşikler, portlar ve allowlist |
| **Gözlemci (Observer)** | `agents/observer.py` | Nginx loglarını milisaniyelik okuma, pencereleme ve istatistik hesaplama |
| **Davranış Kanıt Motoru** | `agents/behavior.py` | Kayan 30s IP penceresi, varyasyon katsayısı ($CV$), deterministik anomali teşhisi |
| **Prompt Güvenliği** | `agents/security.py` | Prompt enjeksiyonuna karşı girdi sanitizasyonu ve uzunluk kısıtlamaları |
| **ReAct Karar Döngüsü** | `agents/agent_loop.py` | GBNF ve OpenAPI şema zorlamalı `thought ➔ action ➔ observation` döngüsü |
| **Gemini İstemcisi** | `agents/gemini_client.py` | Google AI Studio REST entegrasyonu, RPM hız sınırlayıcı ve kota bütçesi |
| **Saldırı Analisti** | `agents/diagnostician.py` | Telemetri ve delil sentezi ile suçlama raporu (`IndictmentReport`) üretimi |
| **Güvenlik Müfettişi** | `agents/verifier.py` | İddianame denetimi, masum müşteri koruması, onay/veto kararı (`VerificationReport`) |
| **Savunma Yürütücüsü** | `agents/executor.py` | Nginx engelleme, hız sınırı, Docker izolasyonu, sağlık kontrolü ve failover |
| **Ortak Durum Yönetimi** | `agents/state.py` | Pencereler, olaylar, aktif karantinalar ve düşünce günlüğü (`system_state`) |
| **Adli Soruşturma Araçları** | `agents/tools.py` | Ajanların çağırdığı adli delil ve güvenlik denetim fonksiyonları |
| **Asenkron API & Worker** | `agents/main.py` | Bağımsız işçiler, olay kuyruğu, GPU kilidi ve FastAPI kontrol uç noktaları |
| **Ters Proxy Gateway** | `gateway/nginx.conf` | JSON loglama, Real-IP çözme, dinamik engelleme ve hız sınırlama |
| **Kimlik Doğrulama** | `services/auth_service/main.py` | Tuzlanmış SHA-256 şifreleme, PyJWT imzalama ve doğrulama |
| **Sipariş Servisi** | `services/order_service/main.py` | Katalog yönetimi, dinamik ödeme yönlendirmesi ve sentetik veri dışa aktarımı |
| **Ödeme Servisleri** | `services/payment_service/main.py` | Ana ve sıcak yedek ödeme, kaos arıza simülasyonu |
| **Trafik Simülatörü** | `simulation/locustfile.py` | 30 IP havuzlu meşru müşteri profilleri (Vitrini gezen, aktif, dikkatsiz) |
| **Saldırı Motoru** | `simulation/attacks.py` | DoS, Brute-Force, Dizin Tarama, Flash Crowd ve Malware simülasyonu |
| **Kullanıcı Paneli** | `dashboard/src/app/` | Canlı React Flow topolojisi, ReAct adımları ve trafik analitik göstergeleri |
