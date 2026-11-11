# 02. Sistem Mimarisi ve Kod Haritası

## 1. Uçtan Uca Sistem Veri Akışı

Sistem, gelen isteklerin işlenmesinden saldırıların engellenmesine kadar kapalı bir döngü halinde çalışır:

1. **Trafik Girişi:**
   * Dış istemcilerden veya `cyber-simulation-v2` simülasyon konteynerinden (arka planda kesintisiz çalışan 5-persona meşru müşteri trafiği ve ön planda tetiklenen saldırı araçları) gelen tüm HTTP istekleri sistemin tek dış kapısı olan **Nginx Ağ Geçidine** (Port 80) ulaşır.
2. **Yönlendirme ve JSON Loglama:**
   * Nginx, istekleri hedef mikroservise yönlendirir. Eş zamanlı olarak her isteğin istemci IP adresini (`X-Forwarded-For`), URL yolunu, durum kodunu, gecikme süresini ve bayt miktarını `/var/log/nginx/access.json.log` dosyasına anında yazar.
3. **Uygulama Mikroservisleri:**
   * İstekler `auth-service` (kimlik doğrulama), `order-service` (sipariş) ve `payment-service` (ödeme) konteynerlerinde işlenir.
4. **Gözlemci Ajan (Observer):**
   * Her 3 saniyede bir log dosyasından yeni eklenen satırları okur. İstemcilerin son 30 saniyelik hareketlerini takip ederek her IP için 24 adet sayısal ve istatistiksel öznitelik çıkarır.
5. **Yapay Zeka Modeli (CyberHybridNet):**
   * İstemcinin 8 ardışık zaman adımındaki özniteliklerini sekans tensörü (`8 adım x 24 öznitelik`) olarak alır ve 6 tehdit sınıfı için Softmax olasılık dağılımı ile dikkat ağırlıklarını hesaplar.
6. **Güvenlik Denetçisi (Verifier / Guardrail):**
   * Modelin aday teşhisini bağımsız kurallarla denetler. Hedefin korumalı sistem bileşeni olup olmadığını ([`check_allowlist`](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/agents/security.py)), meşru bir müşteri izdihamı bulunup bulunmadığını ve modelin güven skorunu kontrol eder; kararı onaylar (`APPROVED`), cezayı hafifletir (`DOWNGRADED`) veya veto eder (`VETOED`).
7. **İcra ve Uygulama (Executor):**
   * Onaylanan engelleme kararlarını Nginx'in `blocklist.conf` dosyasına yazar ve Nginx'e yenileme sinyali (`nginx -s reload`) gönderir. Nginx o IP'den gelen sonraki tüm istekleri milisaniyeler içinde `HTTP 403 Forbidden` (Erişim Yasaklandı) koduyla içeri almadan düşürür. Servis arızalarında ise yedek servise geçişi tetikler.

---

## 2. Docker Konteyner Mimarisi ve Ağ İzolasyonu

Sistem, Docker üzerinde izole bir köprü ağında (`app-net`) bağımsız konteynerler halinde çalışır:

```
[ İnternet / Dış İstemciler ]
           │
           │ Sadece Port 80 Açık
           ▼
  ┌─────────────────┐
  │  nginx-gateway  │ (Port: 80:80)
  └────────┬────────┘
           │
   [ Özel Dahili Ağ: "app-net" ]
           │
           ├───► [auth-service]          (Port: 8000 - Dışa KAPALI)
           ├───► [order-service]         (Port: 8000 - Dışa KAPALI)
           ├───► [payment-service]       (Port: 8000 - Dışa KAPALI)
           ├───► [payment-backup]        (Port: 8000 - Dışa KAPALI)
           └───► [cyber-simulation-v2]   (Tekil Simülasyon Konteyneri: 5-Persona Meşru Trafik & k6, ffuf, hydra, slowhttp, sqlmap)

  ┌────────────────────────────────────────────────────────┐
  │  defense-agent (Otonom Savunma Ajanı - Port 8000:8000)  │
  │  - continuous_defense_worker (3s Kesintisiz Döngü)     │
  │  - /var/log/nginx/ (Erişim Loglarını Okuma)            │
  │  - /etc/nginx/conf.d/ (Engelleme Kurallarını Yazma)    │
  │  - /var/run/docker.sock (Konteyner Yönetim Soketi)     │
  └────────────────────────────────────────────────────────┘
```

### Kritik Güvenlik Prensipleri:
1. **Tek Dış Kapı:** Dış dünyadan yalnızca `nginx-gateway` konteynerinin 80 numaralı portuna erişilebilir.
2. **Dışa Kapalı Mikroservisler:** `auth-service`, `order-service` ve `payment-service` konteynerlerinin dış dünyaya port eşlemesi yoktur. Saldırganlar Nginx kapısını atlayarak doğrudan arka uç servislerine erişemez.
3. **Savunma Ajanının Yetkileri:** `defense-agent` konteyneri logları okumak, engelleme listesini güncellemek ve arızalanan konteynerleri yeniden başlatabilmek için özel dosya ve soket paylaşımlarına sahiptir.

---

## 3. Kod ve Klasör Haritası

Proje dizinindeki temel klasörlerin ve önemli kaynak dosyaların işlevleri aşağıda listelenmiştir:

### A. Savunma Ajanı Modülü (`agents/`)
* **[`agents/main.py`](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/agents/main.py):** Sistemin ana giriş noktasıdır; her 3 saniyede bir kesintisiz çalışan `continuous_defense_worker()` işçisini ve FastAPI web kontrol API'sini yönetir.
* **[`agents/observer.py`](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/agents/observer.py):** Nginx log dosyasını (`access.json.log`) bayt imleciyle kesintisiz okur ve zaman pencereleri oluşturur.
* **[`agents/behavior.py`](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/agents/behavior.py):** 30 saniyelik kayan pencerede istemcilerin davranışlarını izler (`BehaviorTracker`), 24 özniteliği hesaplar ve 8 adımlık sekans tensörlerini hazır tutar.
* **[`agents/diagnostician.py`](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/agents/diagnostician.py):** CyberHybridNet çıkarım motorunu çağırarak tehdit teşhis raporunu (`IndictmentReport`) üreten analist birimidir.
* **[`agents/verifier.py`](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/agents/verifier.py):** Analistin suçlamasını allowlist, müşteri izdihamı ve model güven eşikleri süzgecinden geçirerek onaylayan veya veto eden denetçi birimdir (`VerifierAgent`).
* **[`agents/responder.py`](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/agents/responder.py):** Denetçi kararına göre somut eylem tekliflerini (`ActionProposal`) ve servis yedekleme (failover) planlarını oluşturur.
* **[`agents/executor.py`](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/agents/executor.py):** Nginx `blocklist.conf` dosyasına kural yazar, reload yaptırır, hız sınırlaması uygular ve ödeme servisi çöktüğünde yedek kasaya geçişi icra eder.
* **[`agents/config.py`](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/agents/config.py):** Korumalı altyapı listesi (`ALLOWLIST`), pencere süresi (`WINDOW_SIZE_SECONDS = 3`), sekans uzunluğu (`SEQ_LEN = 8`) ve öznitelik boyutu (`NUM_FEATURES = 24`) gibi merkezi sistem ayarlarını tutar.
* **[`agents/security.py`](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/agents/security.py):** Altyapı koruma denetimini yapan `check_allowlist()` fonksiyonunu ve girdi temizleme (sanitization) güvenlik fonksiyonlarını barındırır.
* **[`agents/state.py`](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/agents/state.py):** Aktif pencereleri, güvenlik olaylarını, karantinadaki IP'leri ve döngü kayıtlarını bellekte tutan ortak durum yöneticisidir (`system_state`).

### B. Derin Öğrenme Paketi (`agents/ml/`)
* **[`agents/ml/model.py`](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/agents/ml/model.py):** 1D-CNN, BiLSTM ve Tek Başlı Zamansal Dikkat katmanlarını içeren `CyberHybridNet` PyTorch model tanımını barındırır.
* **[`agents/ml/features.py`](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/agents/ml/features.py):** Ağ loglarından 24 adet matematiksel ve istatistiksel özniteliği (entropi, varyasyon katsayısı, OWASP imzaları vb.) çıkaran motordur.
* **[`agents/ml/inference.py`](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/agents/ml/inference.py):** Eğitilmiş model ağırlıklarını (`cyber_hybrid_net.pt`) yükleyip anlık çıkarım yapan sınıftır (`DLInferenceEngine`).
* **[`agents/ml/train.py`](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/agents/ml/train.py):** CyberHybridNet modelini `train.npz`, `val.npz` ve `test.npz` kümeleriyle eğiten, sıfır veri sızıntısıyla `norm_stats.npz` çıkaran eğitim betiğidir.
* **[`agents/ml/test_live_pipeline.py`](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/agents/ml/test_live_pipeline.py):** Tüm savunma boru hattını 7 kritik senaryoyla uçtan uca test eden doğrulama betiğidir.

### C. Ağ Geçidi (`gateway/`)
* **[`gateway/nginx.conf`](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/gateway/nginx.conf):** Nginx ana yapılandırması; Real-IP çözümleme (`set_real_ip_from`, `real_ip_header X-Forwarded-For`), JSON analitik log formatı ve dinamik engelleme dosyasının dahil edilmesini (`include`) sağlar.
* **`gateway/conf.d/blocklist.conf`:** Savunma ajanının dinamik olarak `deny <IP>;` satırları eklediği engelleme dosyasıdır.
* **`gateway/conf.d/ratelimit.conf`:** Şüpheli IP'lerin hız sınırına tabi tutulduğu haritalama dosyasıdır.

### D. Mikroservisler (`services/`)
* **[`services/auth_service/main.py`](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/services/auth_service/main.py):** Tuzlanmış SHA-256 şifreleme ve JWT (JSON Web Token) ile kullanıcı girişini doğrulayan servistir.
* **[`services/order_service/main.py`](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/services/order_service/main.py):** Sipariş listeleme, sipariş oluşturma, ödeme yönlendirmesi (`/admin/payment-target`) ve veri sızdırma simülasyonu (`/orders/export`) uç noktalarını sunar.
* **[`services/payment_service/main.py`](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/services/payment_service/main.py):** Tahsilat ve arıza simülasyon uç noktalarını barındırır; sistemde biri ana (`payment-service`), diğeri yedek (`payment-backup`) olmak üzere iki kopya çalışır.

### E. Yeni Trafik ve Simülasyon Altyapısı (`simulation/v2/`)
* **[`simulation/v2/scenarios/`](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/simulation/v2/scenarios/):** 14 adet YAML senaryo tanımı (Normal, Flash Crowd, DoS x3, Brute x3, Scan x3, Malware x2, API Scraping).
* **[`simulation/v2/normal_traffic.py`](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/simulation/v2/normal_traffic.py):** 5 farklı kullanıcı personası (Vitrin gezen, aktif alıcı, sakar 404, bot, izdiham) ile gerçekçi müşteri trafiği üreten simülatör.
* **[`simulation/v2/scenario_runner.py`](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/simulation/v2/scenario_runner.py):** Senaryoları ilgili araç sürücüsüyle (`k6`, `ffuf`, `hydra`, `slowhttptest`, `sqlmap`, `python_custom`) koşturan motor.
* **[`simulation/v2/run_simulation.py`](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/simulation/v2/run_simulation.py):** Tek komutla simülasyon, log toplama, etiketleme ve veri seti üretimini yürüten ana giriş betiği.
* **[`simulation/v2/pipeline/`](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/simulation/v2/pipeline/):** Zemin gerçeği manifestosu (`manifest.py`), Nginx log toplayıcı (`log_collector.py`), IP merkezli etiketleyici (`labeler.py`), sekans tensörü üretici (`dataset_builder.py`) ve %70 Train / %15 Val / %15 Test ayrımı yapan (`splitter.py`) veri boru hattı.

### F. Web Kontrol Paneli (`dashboard/`)
* **[`dashboard/src/app/page.tsx`](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/dashboard/src/app/page.tsx):** Canlı CyberHybridNet model rozeti, 3s kesintisiz döngü göstergesi, `LiveTelemetryStream` canlı akış tablosu (Softmax olasılıkları, 8-adım attention sparkline, öznitelikler, guardrail kontrolleri) ve simülasyon butonlarını sunan Next.js arayüzüdür.
* **[`dashboard/src/app/TopologyFlow.tsx`](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/dashboard/src/app/TopologyFlow.tsx):** Mikroservislerin sağlık durumunu ve yedek kasaya geçişi canlı görselleştiren React Flow ağ topolojisi şemasıdır.

---

## 4. Temel API Uç Noktaları Özeti

### A. Savunma Ajanı API'si (`http://localhost:8000`)
* `GET /health`: Ajan servisinin sağlık durumu.
* `GET /api/dashboard/stats`: Son 3s penceresi istatistikleri ve geçmiş 60 pencerenin trafik özeti.
* `GET /api/dashboard/cycles`: Son 30 savunma döngüsünün canlı telemetri kayıtları (Softmax olasılıkları, attention ağırlıkları, guardrail denetimleri).
* `GET /api/dashboard/topology`: Mikroservis sağlıkları, aktif engeller ve guardrail ret kayıtları.
* `POST /api/simulation/attack`: `cyber-simulation-v2` konteyneri üzerinden saldırı senaryosu başlatır (`dos`, `bruteforce`, `scan`, `flash_crowd`, `malware`).
* `POST /api/simulation/chaos`: Ödeme servisine kontrollü arıza enjekte eder (`fail`, `recover`, `latency`).
* `POST /api/dashboard/reset`: Sistem karantinalarını, log imleçlerini ve bellek tamponunu sıfırlar.

### B. Ağ Geçidi ve Servis Uç Noktaları (`http://localhost:80`)
* `POST /auth/login`: Kullanıcı girişi (Hatalı denemelerde `401 Unauthorized` fırlatır).
* `GET /auth/verify`: JWT token doğrulama.
* `GET /orders`: Sipariş katalog listesi.
* `POST /orders`: Yeni sipariş oluşturma (Arka planda ödeme servisini tetikler).
* `GET /orders/export`: Veri sızdırma testi için sentetik veri dökümü (~35-45 KB).
* `POST /pay`: Ödeme tahsilat işlemi.
* `POST /chaos/fail`: Ödeme servisine 500 hatası verdirme uç noktası.
