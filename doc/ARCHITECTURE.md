# 🏛️ Sistem Mimarisi ve Tasarım Dokümanı (Architecture Document)

Bu doküman, **Çok Ajanlı (MAPE-K & ReAct) Otonom Siber Savunma ve Kendi Kendini İyileştiren Ağ Mimarisi**'nin teknik altyapısını, bileşenler arası veri akışını, çift LLM müzakere döngüsünü ve sınırlandırılmış özerklik (bounded autonomy) mekanizmalarını detaylandırır.

---

## 1. Genel Mimari Bakış (High-Level Architecture)

Sistem, izole bir Docker ağı (`app-net`) içerisinde 8 bağımsız konteyner ile çalışır. Dış dünya ve istemciler sadece **Nginx Gateway (Port 80)** ile iletişim kurar. Tüm iç mikroservisler dış ağa kapalıdır.

```
                      [ İnternet / İstemciler ]
                                  │
                                  ▼
                     ┌─────────────────────────┐
                     │   Nginx Gateway (:80)   │ ◄─── (Dinamik IP Engelleme)
                     └────────────┬────────────┘
                                  │ JSON Access Logs
                                  ▼
      ┌────────────────────────────────────────────────────────┐
      │     Otonom Savunma Ajanı (FastAPI + JSON ReAct :8000)   │
      │                                                        │
      │  [GÖZLEM (3s)]  ➔  [ANALİST (LLM 1)] ⇄ [MÜFETTİŞ (LLM 2)]│
      │  (100 Pencere)     (Qwen3 4B ReAct)    (2 Tur Müzakere)│
      │                             │                          │
      │                             ▼                          │
      │  [UYGULAYICI]  ◄──  [KIRMIZI ÇİZGİ KORUMASI (Kod)]     │
      │  (Nginx Reload)     (Allowlist + Max 5 Blok/Dk)        │
      └───────────────────────────┬────────────────────────────┘
                                  │
                 ┌────────────────┴────────────────┐
                 ▼                                 ▼
      ┌─────────────────────┐           ┌─────────────────────┐
      │  auth-service (:8000)│           │ order-service (:8000)│
      └─────────────────────┘           └──────────┬──────────┘
                                                   │
                                      ┌────────────┴────────────┐
                                      ▼ (Aktif)                 ▼ (Standby)
                           ┌─────────────────────┐   ┌─────────────────────┐
                           │ payment-service     │   │ payment-backup      │
                           │ (Ana Ödeme)         │   │ (Yedek Ödeme)       │
                           └─────────────────────┘   └─────────────────────┘
```

---

## 2. JSON ReAct Çok Ajanlı Mimarisi ve Karar Döngüsü

Sistemde LLM'ler salt metin üreticisi değil, **birincil karar verici otonom ajanlar** olarak konumlandırılmıştır:

### A. JSON ReAct Döngüsü ve Sağlayıcı Mimarisi (`agents/agent_loop.py`)
- **Çoklu Sağlayıcı (Dual-Provider) Desteği:**
  * **Ollama (Lokal):** `format` parametresi üzerinden GBNF JSON Schema kısıtı ile çıktı formatını garantiye alır.
  * **Google Gemini (Bulut):** REST API üzerinden OpenAPI uyumlu `responseSchema` (`GeminiClient`). İstemci seviyesinde hız sınırlayıcı (RPM koruması, 4.5 sn minimum aralık) ve günlük kota sayacı (`scratch/gemini_usage.json`) ile korunur.
- **Düşünce Önceliği:** JSON şemasında `thought` alanı `action` alanından önce tanımlanarak modelin eylem üretmeden önce mutlaka muhakeme yapması garanti edilir (`thought ➔ action ➔ action_input`).
- **İki Aşamalı Karar Çıkarımı (Strict Decision Schema):** Model `final_decision` eylemini seçtiğinde, `action_input` boş veya eksik alan içeriyorsa (küçük/önizleme modellerinde görülebilen boş `{}` durumu), döngü kesilmez; `decision_schema` ile hedeflenmiş ikinci bir çıkarım çağrısı yapılarak zorunlu alanlar eksiksiz temin edilir.
- **Dürüst Hata ve Sınır Yönetimi:** Maksimum adım sınırına (`AGENT_MAX_STEPS = 4`) ulaşıldığında veya LLM bağlantı hatasında sessizce 'NORMAL' veya 'APPROVED' varsayımı yapılmaz. Açıkça `threat_type="ERROR"`, `verdict="ERROR"`, `is_fallback=True` etiketiyle rapor üretilir.
- **Sıralı Adımlar:** Model araç çağrısı (`action != final_decision`) yaptığında araç Python tarafında çalıştırılır ve çıktı `observation` olarak modele geri verilir. Adım sayısı `AGENT_MAX_STEPS=4` ile sınırlandırılmıştır.

### B. Bağımsız Gözlem ve Zamanlayıcı Ayrımı (`agents/main.py`)
- **Bağımsız Gözlem İşçisi (`observation_worker`):** Her 3 saniyede bir Nginx loglarını okur ve 100 pencerelik halka kuyruğa (`window_history`) yazar. Ajanları asla beklemez; bu sayede panel grafikleri LLM çalışırken donmaz.
- **Rutin Zamanlayıcı İşçisi (`routine_timer_worker`):** Her 30 saniyede bir rutin güvenlik taraması ipucu üretir; saldırı olmasa dahi ajanlar rutin olarak sistemi denetler.
- **Ajan Yürütücü İşçisi (`agent_worker_loop`):** `gpu_lock` ile GPU erişimini serileştirir, bekleyen olayları birleştirir (coalescing) ve aynı IP için mükerrer analiz başlatılmasını engeller.

### C. 2 Turlu Müzakere ve Revizyon Döngüsü (`MAX_REVISION_TURNS=2`)
1. **Tur 1 - Analist (LLM 1):** Trafik özetini ve adli araçları (`inspect_ip_payloads`, `query_ip_history`) kullanarak bir iddianame ve eylem teklifi hazırlar.
2. **Tur 1 - Müfettiş (LLM 2):** Teklifi denetler (`check_allowlist`, `check_service_latency`), Flash Crowd ayrımını yapar. Onaylarsa icraya geçilir.
3. **Tur 2 - Analist Revizyonu:** Müfettiş veto ederse, veto gerekçesi Analist'e iletilir (`analyze_revision`). Analist delilleri yeniden değerlendirerek revize edilmiş bir teklif sunar.
4. **Tur 2 - Müfettiş Kararı:** Müfettiş revize teklifi tekrar denetler. İkna olmazsa sistem güvenli tarafta kalmak adına eylemi otomatik olarak `observe` (izle) moduna çeker.

### D. Sınırlandırılmış Özerklik ve Kırmızı Çizgiler (Bounded Autonomy)
Kod müdahalesi sadece aşılmaması gereken kritik kırmızı çizgilerle sınırlandırılmıştır:
- **Kritik Altyapı Korunması (Allowlist):** Gateway, auth, order, payment servisleri ve localhost hiçbir koşulda engellenemez.
- **Blok Taşkını Koruması (Anti-Flood Guardrail):** 60 saniyelik pencerede en fazla 5 IP engellenebilir; fazlası güvenlik kalkanı tarafından reddedilir.
- **Hedef Format Doğrulaması:** Geçersiz veya boş IP adresleri icraya gönderilmez.
- Tüm kod müdahaleleri `red_line_rejections` günlüğüne işlenir ve şeffaf biçimde denetlenir.

---

## 3. IBM MAPE-K Kapalı Döngü Bileşenleri

Sistem, otonom bilişimde (autonomic computing) endüstri standardı olan **IBM MAPE-K** döngüsünü modern ReAct yaklaşımı ile işletir:

### Monitor (Gözlem - `agents/observer.py`)
- Nginx tamponsuz `access.json.log` akışını `file.seek()` / `file.tell()` ile gerçek zamanlı okur.
- Log formatındaki `$bytes_sent`, `$upstream_response_time`, `$time_local`, `$request_uri` ve `$http_user_agent` alanlarını ayrıştırır.
- 3 saniyelik pencereler çıkarır, 100 pencerelik hafıza tamponunda biriktirir.
- İstekler arası zaman aralıklarını hesaplayarak varyans katsayısı (CV < %25) üzerinden periyodik C2 beaconing skorunu, ortalama/toplam aktarılan bayt hacmini ve yanal erişim ipuçlarını dinamik üretir.

### Analyze (Saldırı Analisti - `agents/diagnostician.py`)
- Yerel Ollama altyapısında ReAct döngüsüyle çalışır (`ANALYST_TOOLS`).
- `BRUTEFORCE`, `DOS`, `DDOS`, `SCANNING`, `FLASH_CROWD`, `MALWARE` veya `NORMAL` teşhisini delillere dayandırarak koyar.
- Yeni eklenen adli araştırma araçlarıyla (`check_beaconing`, `check_data_volume`, `check_lateral_movement`) enfekte host ağ anomalilerini adli kanıtlarıyla saptar.

### Plan (Güvenlik Müfettişi - `agents/verifier.py` & `agents/responder.py`)
- ReAct denetim araçlarıyla (`VERIFIER_TOOLS`) etki analizi yapar.
- Meşru yük testleri (Locust) ve sağlık kontrolleri için yanlış alarm koruması işletir.
- Analist ile çok turlu müzakereyi yönetir ve eylem planını onaylar/vetolar.

### Execute (Uygulayıcı - `agents/executor.py`)
- Onaylanan eylemleri altyapıya uygular:
  1. **Nginx Dinamik IP Engelleme:** `/etc/nginx/conf.d/blocklist.conf` dosyasına `deny <IP>;` satırını işler ve `nginx -s reload` sinyali gönderir (~45 ms).
  2. **Hız Sınırlaması (Rate Limiting):** Şüpheli ancak kesinleşmemiş trafik için Nginx limit_req zone üzerinden 2 req/s kısıtlaması uygular.
  3. **Konteyner İzolasyonu (Network Isolate):** Enfekte iç konteynerleri Docker SDK aracılığıyla `app-net` ağından koparır (Allowlist koruması zorunludur).
  4. **Karantina Yönetimi:** Engellenen IP'lere 30 saniyelik TTL süresi tanımlar; süre bitince kural otomatik kaldırılır.
  5. **Yedek Servise Yönlendirme:** Ana ödeme servisi çöktüğünde Sipariş servisinin hedefini Warm Standby olan `payment-backup` servisine aktarır.

---

## 4. Ağ Davranış Analizi Kapsamı ve Sınırları (Scope & Boundaries)

> [!IMPORTANT]
> **Kapsam Beyanı (Scope & Honesty):**
> Bu sistem uç nokta antivirüsü (Endpoint AV/EDR), dosya/ikili (binary) tarayıcısı veya bellek içi süreç analizörü **değildir**.
> Sistem, ağ katmanında (Nginx Gateway logları ve telemetri arabelleği üzerinden) enfekte olmuş bir istemcinin veya tehlikeye düşmüş bir iç servisin sergilediği **ağ davranış anomalilerini** tespit eder:
> - **C2 Beaconing:** Komuta kontrol sunucusuyla düşük jitter'lı (CV < 0.25) sabit aralıklarla kurulan periyodik yoklamalar.
> - **Veri Sızdırma (Data Exfiltration):** Taban çizgisinin (350 B) onlarca katı büyüklükte hassas veri çekme istekleri (örn. `/orders/export`).
> - **Yanal Hareket (Lateral Movement):** Mikroservis alanları arasında yetkisiz dizin ve servis keşif aramaları.
> - **Yanlış Alarm Koruması:** Locust yük testleri, Prometheus ve sağlık kontrolleri `LEGITIMATE_MONITORING_OR_BENIGN` olarak ayrıştırılır; korumalı altyapı bileşenleri ise kırmızı çizgi kuralıyla izole edilemez/engellenemez.

---

## 4. Kendi Kendini İyileştirme (Self-Healing) Mekanizması

Ödeme altyapısında yüksek erişilebilirlik (High Availability) için aktif-pasif Warm Standby modeli kurulmuştur:

```mermaid
sequenceDiagram
    autonumber
    actor User as Müşteri
    participant Gateway as Nginx Gateway
    participant Order as order-service
    participant PayPrimary as payment-service (Ana)
    participant PayBackup as payment-backup (Yedek)
    participant Agent as Otonom Ajan (MAPE-K & ReAct)

    User->>Gateway: POST /orders
    Gateway->>Order: Sipariş İsteği
    Order->>PayPrimary: POST /pay (500 Arıza Enjeksiyonu!)
    PayPrimary-->>Order: 500 Internal Server Error
    
    Agent->>PayPrimary: GET /health (Sağlık Kontrolü Başarısız!)
    Agent->>Order: POST /admin/payment-target -> payment-backup
    Note over Order,PayBackup: Trafik anında yedek servise aktarıldı
    
    User->>Gateway: POST /orders (Tekrar)
    Gateway->>Order: Sipariş İsteği
    Order->>PayBackup: POST /pay
    PayBackup-->>Order: 200 OK (Ödeme Başarılı)
    Order-->>User: 200 OK (Sipariş Onaylandı)
```

---

## 5. Donanım ve Model Seçimi Gerekçesi

- **Birincil Model (Lokal):** `qwen3:4b` (Qwen3 4B Parametre - Varsayılan)
  - `think: false` / prompt ile düşünme modu devre dışı bırakılarak doğrudan yapısal ReAct adımlarına odaklanması sağlanmıştır.
  - Model boyutu: **2.5 GB**. 6 GB VRAM'e sahip GPU'larda (örn. RTX 4050 Laptop) tamamen ekran kartı belleğinde sıfır API maliyeti ve yüksek hızla çalışır.
- **Alternatif / Deney Modeli (Bulut):** `gemini-3-flash-preview` (Google AI Studio REST API)
  - `LLM_PROVIDER=gemini` ile etkinleştirilir.
  - REST tabanlı, minimum 4.5 sn aralık sınırlamalı (RPM koruması) ve günlük kota bütçeli (`scratch/gemini_usage.json`).
  - Gelişmiş akıl yürütme ve çok dilli güvenlik muhakemesi kıyaslamaları için kullanılır.
- **Yedek Modeller:** `qwen2.5:3b` ve `llama3.2:3b`.
- **Ortalama Yanıt Süresi:** Adım başına **0.8 – 1.8 saniye**. Hızlı araç çağırma ve karar verme kabiliyeti sunar.
- **Neden ReAct ve Sınırlandırılmış Özerklik?** Klasik sabit kurallı if-else blokları yerine, modelin duruma göre adli araçları kendisinin seçmesi ve iki bağımsız LLM'in birbirini denetleyerek müzakere etmesi, yanlış alarmları (özellikle Flash Crowd) en aza indirir.
