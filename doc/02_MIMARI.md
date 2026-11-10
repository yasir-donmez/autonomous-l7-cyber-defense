# 02. Sistem Mimarisi ve Kod Haritası

## 1. Uçtan Uca Sistem Veri Akışı

Sistem, gelen isteklerin işlenmesinden saldırıların engellenmesine kadar kapalı bir döngü halinde çalışır:

1. **Trafik Girişi:**
   * İnternetten, Locust test aracından veya simülatörlerden gelen tüm HTTP istekleri sistemin tek dış kapısı olan **Nginx Ağ Geçidine** (Port 80) ulaşır.
2. **Yönlendirme ve JSON Loglama:**
   * Nginx, istekleri hedef mikroservise yönlendirir. Eş zamanlı olarak her isteğin IP adresini, URL yolunu, yanıt kodunu, gecikme süresini ve bayt miktarını `/var/log/nginx/access.json.log` dosyasına anında yazar.
3. **Uygulama Mikroservisleri:**
   * İstekler `auth-service` (kimlik doğrulama), `order-service` (sipariş) ve `payment-service` (ödeme) konteynerlerinde işlenir.
4. **Gözlemci Ajan (Observer):**
   * Her 3 saniyede bir log dosyasından yeni eklenen satırları okur. İstemcilerin son 30 saniyelik hareketlerini takip ederek her IP için 24 adet sayısal ve istatistiksel öznitelik çıkarır.
5. **Yapay Zeka Modeli (CyberHybridNet):**
   * İstemcinin 8 ardışık zaman adımındaki özniteliklerini sekans tensörü (çok boyutlu veri matrisi) olarak alır ve 6 tehdit sınıfı için olasılık dağılımı hesaplar.
6. **Güvenlik Denetçisi (Verifier / Guardrail):**
   * Modelin teşhisini bağımsız kurallarla denetler. Hedefin korumalı sistem bileşeni olup olmadığını (Allowlist), meşru bir müşteri izdihamı bulunup bulunmadığını ve modelin güven skorunu kontrol eder; kararı onaylar (`APPROVED`), cezayı hafifletir (`DOWNGRADED`) veya veto eder (`VETOED`).
7. **İcra ve Uygulama (Executor):**
   * Onaylanan engelleme kararlarını Nginx'in `blocklist.conf` dosyasına yazar ve Nginx'e hafif bir yenileme sinyali (`nginx -s reload`) gönderir. Nginx o IP'den gelen sonraki tüm istekleri milisaniyeler içinde `HTTP 403 Forbidden` (Erişim Yasaklandı) koduyla içeri almadan düşürür. Servis arızalarında ise yedek servise geçişi tetikler.

---

## 2. Docker Konteyner Mimarisi ve Ağ İzolasyonu

Sistem, Docker üzerinde izole bir köprü ağında (`app-net`) 8 bağımsız konteyner halinde çalışır:

```
[ İnternet / İstemciler ]
           │
           │ Sadece Port 80 Açık
           ▼
  ┌─────────────────┐
  │  nginx-gateway  │ (Port: 80:80)
  └────────┬────────┘
           │
   [ Özel Dahili Ağ: "app-net" ]
           │
           ├───► [auth-service]    (Port: 8000 - Dışa KAPALI)
           ├───► [order-service]   (Port: 8000 - Dışa KAPALI)
           ├───► [payment-service] (Port: 8000 - Dışa KAPALI)
           ├───► [payment-backup]  (Port: 8000 - Dışa KAPALI)
           ├───► [locust-traffic]  (Dahili Meşru İstemci)
           └───► [attacker]        (Dahili Test Simülatörü)

  ┌────────────────────────────────────────────────────────┐
  │  defense-agent (Otonom Savunma Ajanı - Port 8000:8000)  │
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
* **[`agents/main.py`](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/agents/main.py):** Sistemin ana giriş noktasıdır; 3 saniyelik gözlem işçisini, 30 saniyelik rutin zamanlayıcıyı, olay kuyruğunu ve FastAPI web sunucusunu çalıştırır.
* **[`agents/observer.py`](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/agents/observer.py):** Nginx log dosyasını (`access.json.log`) bayt imleciyle kesintisiz okur ve zaman pencereleri oluşturur.
* **[`agents/behavior.py`](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/agents/behavior.py):** 30 saniyelik kayan pencerede istemcilerin davranışlarını izler (`BehaviorTracker`), 24 özniteliği hesaplar ve sekans tensörlerini hazır tutar.
* **[`agents/diagnostician.py`](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/agents/diagnostician.py):** CyberHybridNet çıkarım motorunu çağırarak tehdit teşhis raporunu (`IndictmentReport`) üreten analist birimidir.
* **[`agents/verifier.py`](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/agents/verifier.py):** Analistin suçlamasını allowlist, müşteri izdihamı ve model güven eşikleri süzgecinden geçirerek onaylayan veya veto eden denetçi birimdir (`VerifierAgent`).
* **[`agents/responder.py`](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/agents/responder.py):** Analist ile Denetçi arasındaki koordinasyonu yönetir ve eylem tekliflerini (`ActionProposal`) ve servis yedekleme planlarını oluşturur.
* **[`agents/executor.py`](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/agents/executor.py):** Nginx `blocklist.conf` dosyasına kural yazar, reload yaptırır, hız sınırlaması uygular ve ödeme servisi çöktüğünde yedek kasaya geçişi icra eder.
* **[`agents/config.py`](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/agents/config.py):** Korumalı altyapı listesi (`ALLOWLIST`), zaman aralıkları, log dosya yolları ve eşik parametrelerinin tanımlandığı konfigürasyon dosyasıdır.
* **[`agents/tools.py`](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/agents/tools.py):** Ajanların şüpheli IP yüklerini, istek geçmişini ve servis gecikmelerini sorgulamak için kullandığı adli araç fonksiyonlarını barındırır.
* **[`agents/state.py`](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/agents/state.py):** Aktif pencereleri, güvenlik olaylarını, karantinadaki IP'leri ve düşünce günlüğünü bellekte tutan ortak durum yöneticisidir (`system_state`).
* **[`agents/security.py`](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/agents/security.py):** Loglardan okunan metinleri ve başlıkları temizleyerek enjeksiyon saldırılarını önleyen güvenlik modülüdür.

### B. Derin Öğrenme Paketi (`agents/ml/`)
* **[`agents/ml/model.py`](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/agents/ml/model.py):** 1D-CNN, BiLSTM ve Tek Başlı Zamansal Dikkat katmanlarını içeren `CyberHybridNet` PyTorch model tanımını barındırır.
* **[`agents/ml/features.py`](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/agents/ml/features.py):** Ağ loglarından 24 adet matematiksel ve istatistiksel özniteliği (entropi, varyasyon katsayısı, OWASP imzaları vb.) çıkaran motordur.
* **[`agents/ml/inference.py`](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/agents/ml/inference.py):** Eğitilmiş model ağırlıklarını (`cyber_hybrid_net.pt`) yükleyip anlık çıkarım yapan sınıftır (`DLInferenceEngine`).
* **[`agents/ml/dataset.py`](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/agents/ml/dataset.py):** Eğitim ve doğrulama için gerçekçi sınır gürültülerine sahip sekans tensörleri üreten veri kümesi sınıfıdır.
* **[`agents/ml/train.py`](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/agents/ml/train.py):** CyberHybridNet modelini eğiten ve ağırlıkları diske kaydeden eğitim betiğidir.
* **[`agents/ml/test_live_pipeline.py`](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/agents/ml/test_live_pipeline.py):** Tüm boru hattını 7 kritik senaryoyla uçtan uca test eden doğrulama betiğidir.

### C. Ağ Geçidi (`gateway/`)
* **[`gateway/nginx.conf`](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/gateway/nginx.conf):** Nginx ana yapılandırması; Real-IP çözümleme, JSON analitik log formatı ve dinamik engelleme dosyasının dahil edilmesini (`include`) sağlar.
* **`gateway/conf.d/blocklist.conf`:** Savunma ajanının dinamik olarak `deny <IP>;` satırları eklediği engelleme dosyasıdır.
* **`gateway/conf.d/ratelimit.conf`:** Şüpheli IP'lerin hız sınırına tabi tutulduğu haritalama dosyasıdır.

### D. Mikroservisler (`services/`)
* **[`services/auth_service/main.py`](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/services/auth_service/main.py):** Tuzlanmış SHA-256 şifreleme ve JWT (JSON Web Token) ile kullanıcı girişini doğrulayan servistir.
* **[`services/order_service/main.py`](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/services/order_service/main.py):** Sipariş listeleme, sipariş oluşturma, ödeme yönlendirmesi (`/admin/payment-target`) ve veri sızdırma simülasyonu (`/orders/export`) uç noktalarını sunar.
* **[`services/payment_service/main.py`](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/services/payment_service/main.py):** Tahsilat ve arıza simülasyon uç noktalarını barındırır; sistemde biri ana (`payment-service`), diğeri yedek (`payment-backup`) olmak üzere iki kopya çalışır.

### E. Simülasyon ve Test Araçları (`simulation/` ve `tests/`)
* **[`simulation/locustfile.py`](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/simulation/locustfile.py):** 30 meşru IP ve 3 farklı kullanıcı profili ile kesintisiz gerçekçi müşteri trafiği üreten Locust motorudur.
* **[`simulation/attacks.py`](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/simulation/attacks.py):** DoS, Brute-Force, OWASP Tarama, Flash Crowd ve Malware senaryolarını tetikleyen simülatördür.
* **`tests/`:** Sistemin tüm parçalarını doğrulayan 51 adet pytest birim ve entegrasyon testini içerir.

### F. Web Kontrol Paneli (`dashboard/`)
* **[`dashboard/src/app/page.tsx`](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/dashboard/src/app/page.tsx):** Canlı trafik grafiklerini, savunma döngüsü adımlarını ve simülasyon butonlarını sunan Next.js arayüzüdür.
* **[`dashboard/src/app/TopologyFlow.tsx`](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/dashboard/src/app/TopologyFlow.tsx):** Mikroservislerin sağlık durumunu ve yedek kasaya geçişi canlı görselleştiren React Flow ağ topolojisi şemasıdır.

---

## 4. Temel API Uç Noktaları Özeti

### A. Savunma Ajanı API'si (`http://localhost:8000`)
* `GET /health`: Ajan servisinin sağlık durumu.
* `GET /api/dashboard/stats`: Son pencere istatistikleri ve geçmiş 30 pencerenin trafik özeti.
* `GET /api/dashboard/cycles`: Gözlemci, Analist, Denetçi ve İcra adımlarını içeren savunma döngüsü kayıtları.
* `GET /api/dashboard/topology`: Mikroservis sağlıkları, aktif engeller ve guardrail ret kayıtları.
* `POST /api/simulation/attack`: Saldırı simülasyonu başlatır (`dos`, `bruteforce`, `scan`, `flash_crowd`, `malware`).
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
