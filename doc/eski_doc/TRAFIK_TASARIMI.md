# 🌐 Yeni Trafik ve Siber Saldırı Simülasyonu Tasarım Belgesi
## Çok Vektörlü L7 Tehdit Üretimi, Sentetik Müşteri Davranış Modeli ve Derin Öğrenme Veri Boru Hattı

Bu belge; e-ticaret mikroservis mimarisini koruyan **CyberHybridNet** derin öğrenme modelinin eğitilmesi, test edilmesi ve jüri önünde canlı doğrulanması için gereken **yeni nesil trafik ve saldırı simülasyon altyapısının** mimari tasarımını içerir.

> **Hoca ve Danışman Kısıtı:** Sistemde klasik makine öğrenmesi algoritmaları (Random Forest, SVM, Karar Ağaçları vb.) kesinlikle kullanılmayacaktır. Tüm sınıflandırma ve zamansal örüntü yakalama işi, projenin özgün derin öğrenme modeli olan **CyberHybridNet (1D-CNN + BiLSTM + Tek Başlı Zamansal Dikkat)** sinir ağı tarafından yürütülecektir.

---

## 1. Amaç ve Kapsam

### 1.1. Temel Amaç
Gerçek bir e-ticaret platformunda siber güvenlik verisi toplamak; müşteri gizliliği (KVKK/GDPR), ticari sırların korunması ve kontrollü saldırı başlatmanın hukuki riskleri nedeniyle son derece zordur. Bu nedenle endüstri standardı modern araçlarla donatılmış, gerçeğinden farksız bir **sentetik trafik ve saldırı laboratuvarı** kurulması hedeflenmektedir.

Bu laboratuvarın amacı:
1. Gerçek insan müşterilerin gezintilerini, sepet oluşturma ve ödeme adımlarını gerçeğe uygun şekilde taklit etmek.
2. Endüstri standardı saldırı araçlarıyla (Hydra, ffuf, k6, sqlmap vb.) çok vektörlü saldırılar üreterek Nginx erişim loglarına yansıtmak.
3. Üretilen trafiği tekil istemci (IP) bazında otomatik ve hatasız etiketleyerek CyberHybridNet derin öğrenme modeline yüksek kaliteli eğitim ve test sekansları sağlamaktır.

### 1.2. Kapsam: L7 (Uygulama Katmanı)
Simülasyon ve savunma mimarisi tamamen **OSI 7. Katman (Application Layer / HTTP Düzeyi)** ile sınırlıdır:
* **Kapsam İçi Göstergeler:** HTTP istek metotları (GET, POST), URL yolları ve sorgu parametreleri, HTTP yanıt durum kodları (200, 401, 403, 404, 500), istekler arası zaman aralıkları (inter-arrival time), User-Agent tarayıcı başlıkları, sunucu işleme gecikmesi (`request_time`), dönen veri boyutu (`bytes_sent`) ve URI karakter dizisi karmaşıklığı (Shannon Entropisi).
* **Kapsam Dışı Alanlar (Dürüst Sınırlar):**
  * **L3 / L4 Katmanı:** SYN Flood, UDP Amplification, ICMP Ping Flood gibi ağ ve taşıma katmanı saldırıları (bunlar işletim sistemi çekirdeği veya donanımsal güvenlik duvarları seviyesinde çözülür; Nginx loglarına düşmez).
  * **Paket / Pcap Düzeyi İnceleme:** TCP bayrakları, ham paket başlıkları veya şifrelenmiş TLS paket yüklerinin ikili (binary) analizi.
  * **Dosya Tabanlı / İkili (Binary) Zararlı Analizi:** Sunucuya yüklenen bir `.exe`, `.elf` veya betik dosyasının zararlı kod analizi (bu EDR/Antivirüs yazılımlarının işidir; sistemimiz ağ davranış anomalilerini izler).

---

## 2. Normal Trafik Davranış Modeli (Gerçekçi Müşteri Simülasyonu)

Sistemin saldırıları doğru tespit edebilmesi için, meşru müşteri trafiğinin davranış kalıplarını kusursuzca modellemesi gerekir. Normal trafik, tekdüze ve yapay istekler göndermek yerine **gerçek insan alışkanlıklarını** taklit eden 5 farklı aktör profilinden (Persona) oluşur:

### 2.1. E-Ticaret Kullanıcı Yolculukları (User Journeys)

Tüm senaryolar sistemin çalışan gerçek mikroservis uç noktalarını kullanır:

```
[ İstemci ]
    │
    ├── (1) Vitrin Gezintisi ─────► GET  /orders  (Ürünleri listele)
    │
    ├── (2) Üye Girişi ───────────► POST /auth/login  (JWT oturum bileti al)
    │                               GET  /auth/verify (Bilet geçerliliğini teyit et)
    │
    ├── (3) Sipariş Oluşturma ───► POST /orders (Sepeti onayla & tahsilat yap)
    │                               (Arka planda POST payment-service/pay tetiklenir)
    │
    ├── (4) Sakar Kullanıcı ──────► GET  /orders/eski-urun-123 (Doğal %1-2 404 hatası)
    │
    └── (5) İzleme & Sağlık ──────► GET  /health (Prometheus / Uptime yoklaması)
```

1. **Vitrini Gezen Müşteriler (Window Shoppers - %60 Ağırlık):**
   * Sisteme üye girişi yapmaz.
   * Ürün kataloglarını inceler (`GET /orders`).
   * İki istek arasında insanların sayfayı okuma süresini temsil eden **1.5 ila 4.5 saniyelik rastgele düşünme süreleri (think time / dwell time)** ile bekler.
2. **Aktif Alışveriş Yapan Müşteriler (Active Buyers - %25 Ağırlık):**
   * Önce geçerli kullanıcı bilgileriyle oturum açar (`POST /auth/login`), imzalı JWT oturum bileti alır.
   * `Authorization: Bearer <token>` başlığıyla sipariş oluşturur (`POST /orders`). Bu işlem arka planda ödeme servisini (`payment-service`) tetikler.
   * İstek aralıkları 2.0 ila 6.0 saniye arasında değişir; yanıt kodları %100 `200 OK` döner.
3. **Hata Yapan / Sakar Müşteriler (Imperfect Users - %8 Ağırlık):**
   * İnsan hatalarını ve doğal web gürültüsünü temsil eder.
   * Tarayıcı geçmişindeki kırık veya süresi dolmuş ürün linklerine tıklar (`GET /orders/outdated-slug`), doğal olarak az miktarda `%1-%2` oranında `HTTP 404 Not Found` hatası üretir.
   * *Önemli Gerçeklik Kuralı:* Normal müşteriler taban çizgisinde asla ardışık hatalı şifre (401) denemesi yapmaz; meşru trafikte 401 oranı sıfıra yakındır.
4. **Meşru Botlar ve Altyapı İstemcileri (%7 Ağırlık):**
   * Sistem durumunu sürekli denetleyen izleme araçları (Prometheus, Docker Healthcheck, Uptime robotları).
   * Belirli periyotlarla (ör. 10 saniyede bir) `/health` uç noktasını yoklar.
   * User-Agent başlığında meşru bot kimliği taşır.

### 2.2. Gün İçi Dalgalanma (Diurnal Cycle) ve Rastgelelik Modeli
* İnsanların internet trafiği saatlik olarak sabit kalmaz; Poisson dağılımına (rastgele varış zamanı modellemesi) uygun olarak dalgalanır.
* Simülatör, istekler arasındaki zaman aralığını (inter-arrival time) rastgeleleştirerek varyasyon katsayısını ($CV = \sigma / \mu$) insanların doğal düzensizliğine uygun olarak **$CV > 0.70$** seviyesinde tutar.

### 2.3. Meşru Kampanya İzdihamı (Flash Crowd / Black Friday)
* **Senaryo:** Büyük bir indirim kampanyasında sisteme aynı anda binlerce müşterinin akın etmesi.
* **Trafik Özellikleri:**
  * Toplam istek hızı (RPS) DoS saldırısındaki gibi saniyede 50-100 istek seviyesine fırlar.
  * **Ayırt Edici Fark 1 (Dağıtıklık):** Trafik tek bir IP'den değil, 30'dan fazla farklı meşru müşteri IP'sinden gelir.
  * **Ayırt Edici Fark 2 (Baskınlık Yok):** Hiçbir tekil IP toplam trafiğin %25'inden fazlasını kaplamaz.
  * **Ayırt Edici Fark 3 (Hata Yok):** Müşteriler meşru sayfaları gezdiği için HTTP 200 başarı oranı %95'in üzerindedir, hata oranı %5'in altındadır.
* **Savunma Amacı:** Model ve Denetçi bu durumu DoS sanmamalı, masum müşterileri asla engellememelidir (`observe`).

---

## 3. Siber Saldırı Sınıfları ve Simülasyon Araçları

Laboratuvar altyapısında en az 6 sınıf üretilecek; her saldırı sınıfı için hem endüstri standardı siber güvenlik araçları hem de parametrik özel betikler kullanılacaktır.

### 3.1. Sınıf 1: NORMAL (Meşru Kullanıcı Trafiği)
* **Kullanılacak Araç:** `k6` (modern yük testi aracı) veya `Locust` (Python tabanlı dağıtık kullanıcı motoru).
* **Gerekçe:** Gerçek tarayıcı başlıkları rotasyonu, oturum çerezi (cookie) yönetimi ve kullanıcı yolculuklarını asenkron olarak en gerçekçi taklit eden araçlardır.

### 3.2. Sınıf 2: FLASH_CROWD (Meşru İzdiham - Saldırı Değildir)
* **Kullanılacak Araç:** `k6` veya `Locust` (yüksek eşzamanlı sanal kullanıcı modu).
* **Parametreler:** 30 farklı kaynak IP simülasyonu, 60-100 RPS yük, %100 HTTP 200 yanıtı.

### 3.3. Sınıf 3: DOS (Hizmet Engelleme Saldırısı)
* **Kullanılacak Gerçek Araçlar:** 
  1. **`slowhttptest` (Slowloris & Slow POST):** Sunucu soketlerini tüketmek için istek gövdesini milim milim (saniyede 1 bayt) gönderen sinsi L7 DoS aracı.
  2. **`wrk` / `hey`:** Tek bir kaynaktan çok yüksek eşzamanlı bağlantıyla sunucu işlemcisini kilitleyen yüksek hızlı HTTP flood araçları.
  3. **Özel Asenkron Python Scripti (Asyncio Flood):**
     * *Neden Özel Script?* Akademik gerçekçilik için "Dalgalı Darbe (Pulsating Waves: 3s yük, 1s duraklama)" ve önbellek atlatma (cache-buster: `?_cb=random_hex`) taktiklerini enjekte edebilmek için.
* **Parametre Varyantları:**
  * Hızlı DoS: Tek IP'den 80-120 req/s.
  * Dalgalı DoS: 3 saniye 90 req/s, 1 saniye bekleme.
  * Asimetrik Ağır Yük: Sunucuda veritabanı sorgusu tetikleyen ağır `POST /orders` yükleri (%40 oranında).

### 3.4. Sınıf 4: BRUTEFORCE (Kaba Kuvvet ve Kimlik Doğrulama Saldırıları)
* **Kullanılacak Gerçek Araçlar:**
  1. **`Hydra`:** Web formlarına yönelik en yaygın açık kaynaklı parola kırma aracı.
  2. **`ffuf` (Fuzz Faster U Fool):** `/auth/login` uç noktasına kullanıcı adı ve şifre püskürten yüksek hızlı fuzzer.
  3. **Özel Python Scripti:**
     * *Neden Özel Script?* SQL Injection bypass denemelerini (`admin' OR '1'='1'--`), değişken ağ gecikmelerini (jitter: istekler arası 0.1s - 0.3s rastgele bekleme) ve sahte Chrome/Safari User-Agent rotasyonunu birlikte uygulayabilmek için.
* **Parametre Varyantları:**
  * Klasik Kaba Kuvvet: Tek bir kullanıcı adına (`admin`) yüzlerce şifre deneme.
  * Parola Püskürtme (Password Spraying): 10 farklı kullanıcı adına (`admin`, `root`, `support`, `yasir` vb.) en popüler sızdırılmış şifreleri tek tek deneme.
  * SQLi Login Bypass: Kullanıcı adı alanına kimlik doğrulama atlatma kalıpları enjekte etme.

### 3.5. Sınıf 5: SCANNING (OWASP Zafiyet ve Dizin Keşif Taraması)
* **Kullanılacak Gerçek Araçlar:**
  1. **`Gobuster` / `ffuf`:** Sistemdeki gizli dosya ve dizinleri (`.env`, `.git`, `backup.sql`, `phpmyadmin`) arayan sözlük tabanlı dizin tarayıcılar.
  2. **`Nikto`:** Web sunucusuna yönelik 6000'den fazla bilinen zafiyet probunu gönderen klasik web zafiyet tarayıcısı.
  3. **`sqlmap`:** Parametreler üzerinde SQL Injection açığı arayan otomatik tarama aracı.
* **Parametre Varyantları:**
  * Hızlı Dizin Fuzzing: Saniyede 40-60 istek ile var olmayan yolları tarama (yüksek 404 hata oranı).
  * Zafiyet Sondalama: Path Traversal (`../../../../etc/passwd`), XSS (`<script>alert(1)</script>`) ve SQLi (`UNION SELECT`) imzalı istekler gönderme.

### 3.6. Sınıf 6: MALWARE (Enfekte Cihaz, C2 Beaconing ve Veri Sızdırma)
* **Kullanılacak Yöntem:** Özel Python Simülatörü (`malware_agent.py`).
  * *Neden Özel Simülatör?* C2 (Komuta Kontrol) kalp atışı sinyalleşmesi ve iç ağdan dışarıya veri sızdırma davranışı, genel saldırı araçlarının (Hydra/Gobuster) kapsamına girmez; virüs bulaşmış bir iç sunucunun davranışını gerektirir.
* **Gerçekçi Üretim Mekanizması:**
  1. **C2 Beaconing (Periyodik Kalp Atışı):** Enfekte host, harici C2 sunucusuna her $0.75 \pm 0.03$ saniyede bir katı bir ritimle HTTP GET isteği gönderir (`/orders?beacon=heartbeat&token=<high_entropy_b64>`). İstek aralıklarının varyasyon katsayısı virüsün katı ritmi nedeniyle aşırı düşüktür ($CV < 0.12$).
  2. **Veri Sızdırma (Data Exfiltration):** Belirli aralıklarla `/orders/export` uç noktasına istek atarak sunucudan dönen 35-45 KB büyüklüğündeki sentetik müşteri veritabanı dökümünü parça parça dışarı çeker (olağan 350 baytlık yanıtın 100 katı).
  3. **Yanal Hareket (Lateral Movement):** İç ağdaki diğer mikroservis uç noktalarını (`/auth/tokens`, `/payment/keys`) gizlice yoklar.

---

## 4. Docker Uygulanabilirliği ve Kaynak IP Simülasyonu

### 4.1. Konteyner Mimarisi
Simülasyon araçları sisteme zarar vermemesi ve izole edilebilmesi için bağımsız konteynerlerde çalıştırılır:
1. `traffic-generator`: Locust veya k6 motorunu çalıştıran meşru müşteri konteyneri.
2. `attacker-suite`: Kali Linux veya Alpine tabanlı, içerisinde `k6`, `ffuf`, `hydra`, `sqlmap`, `slowhttptest` ve özel saldırı betiklerini barındıran saldırı laboratuvarı konteyneri.

```
┌────────────────────────────────────────────────────────┐
│                   DOCKER "app-net" AĞI                 │
│                                                        │
│  ┌──────────────────────┐    ┌──────────────────────┐  │
│  │  traffic-generator   │    │    attacker-suite    │  │
│  │ (k6 / Locust meşru)  │    │ (Hydra, ffuf, script)│  │
│  └──────────┬───────────┘    └──────────┬───────────┘  │
│             │                           │              │
│   X-Forwarded-For: Müşteri IP    X-Forwarded-For: Saldırgan IP
│             │                           │              │
│             └─────────────┬─────────────┘              │
│                           ▼                            │
│              ┌─────────────────────────┐               │
│              │   Nginx Gateway (:80)   │               │
│              │ - set_real_ip_from ...  │               │
│              │ - real_ip_header XFF    │               │
│              └────────────┬────────────┘               │
│                           ▼                            │
│           /var/log/nginx/access.json.log               │
│                           ▼                            │
│              ┌─────────────────────────┐               │
│              │  CyberHybridNet Savunma │               │
│              └─────────────────────────┘               │
└────────────────────────────────────────────────────────┘
```

### 4.2. Farklı Kaynak IP Üretimi: Koddan Doğrulanan Gerçek Mimari
Simülasyonda en kritik mühendislik sorusu şudur: *Docker konteynerinin tek bir dahili IP'si varken, yüzlerce farklı meşru veya saldırgan IP adresi sisteme nasıl gösterilir?*

**Koddan Doğrulanan Mekanizma:**
1. **Nginx Yapılandırması ([`gateway/nginx.conf:61-62`](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/gateway/nginx.conf#L61-L62)):**
   ```nginx
   set_real_ip_from 172.16.0.0/12;
   real_ip_header X-Forwarded-For;
   ```
   Nginx, Docker'ın dahili köprü ağından (`172.16.0.0/12`) gelen isteklerdeki `X-Forwarded-For` HTTP başlığını okur ve sunucunun dahili `$remote_addr` değişkenini bu başlığa eşitler.
2. **Gözlemci Ajan ([`agents/observer.py:89-94`](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/agents/observer.py#L89-L94)):**
   ```python
   xff = r.get("x_forwarded_for") or r.get("http_x_forwarded_for")
   if xff and xff != "-" and str(xff).strip():
       ip = str(xff).split(",")[0].strip()
   else:
       ip = r.get("remote_addr", "unknown")
   ```
   Savunma ajanımız logları okurken birincil kimlik olarak `X-Forwarded-For` başlığını baz alır.
3. **Nginx Dinamik Engelleme ([`gateway/conf.d/blocklist.conf`](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/gateway/conf.d/blocklist.conf)):**
   Nginx'in `deny <IP>;` direktifi de `$remote_addr` üzerinden çalıştığı için, simülatörün başlığa koyduğu IP ile Nginx'in engellediği IP **birebir aynı olur.**

**Sonuç:** `traffic-generator` veya `attacker-suite` konteyneri tek bir satır kodla (`headers={"X-Forwarded-For": "198.51.100.22"}`) dilediği kadar farklı istemci IP'si simüle edebilir. Nginx de savunma sistemi de bunu gerçek bir dış istemci olarak işler ve engeller.

### 4.3. Windows ve Docker Desktop Kısıtları
* **Host Ağı Kısıtı:** Windows ortamındaki Docker Desktop'ta Linux'taki gibi `network_mode: host` doğrudan çalışmaz; sanal makine (WSL2) katmanı araya girer. Bu nedenle köprü ağı (`bridge driver - app-net`) üzerinden `X-Forwarded-For` enjeksiyonu Windows için **en kararlı ve platform bağımsız çözümdür.**
* **WSL2 Bellek Yönetimi:** Ağır yük testlerinde (örn. 500+ RPS) Docker sanal makinesinin RAM'i dolmaması için `.wslconfig` dosyasında bellek tavanı (örn. 4 GB - 6 GB) sınırlandırılmalıdır.

---

## 5. Uçtan Uca Veri Akışı ve Otomatik Etiketleme (Ground Truth)

Simülasyondan toplanan verilerin CyberHybridNet'in eğitiminde kullanılabilmesi için otomatik ve matematiksel kesinlikte etiketlenmesi (Ground Truth Mapping) gerekir:

```
[ Simülasyon Koşusu ]
       │
       ├── Meşru Trafik (Locust/k6): IP Havuzu A (198.51.100.1 - 198.51.100.50)
       └── Saldırı Aracı (Hydra/k6): IP Havuzu B (203.0.113.1 - 203.0.113.10)
       │
       ▼
[ Nginx Gateway ] ──► access.json.log (Zaman damgası, IP, URL, Status, Bayt)
       │
       ▼
[ Otomatik Etiketleyici (dataset_builder.py) ]
       │
       ├── Kural: IP Havuzu B ve t ∈ [Saldırı Başlangıç, Bitiş] ──► Etiket: BRUTEFORCE
       └── Kural: IP Havuzu A ──► Etiket: NORMAL (veya FLASH_CROWD)
       │
       ▼
[ agents/ml/features.py (Canlı Sistemle AYNI Kod!) ]
       │
       ▼
[ 8 Adım x 24 Öznitelik Tensörleri (cyber_traffic_sequences.npz) ]
```

### 5.1. Karışık Trafikte Etiket Belirsizliğinin (Label Ambiguity) Çözümü
Gerçek dünyada bir web sitesi saldırı altındayken, aynı anda meşru müşteriler de sitede alışveriş yapmaya devam eder.
* **Hatalı Yaklaşım:** Belirli bir 3 saniyelik zaman dilimine toptan "DOS" etiketi yapıştırmak yanlıştır; çünkü o anda sitede olan masum müşterinin istekleri de saldırı gibi etiketlenir (veri kirliliği).
* **Bizim Çözümümüz (İstemci Merkezli Etiketleme / IP-Centric Labeling):**
  * Etiketleme tüm sunucuya değil, **IP başına kayan sekansa** verilir.
  * `203.0.113.88` IP'sinin ürettiği 8 adımlık tensör `DOS` olarak etiketlenirken; o sırada yan sekmede gezen `198.51.100.12` IP'sinin 8 adımlık tensörü `NORMAL` olarak etiketlenir.
  * Böylece model, aynı sunucu üzerinde eşzamanlı akan meşru kullanıcı ile saldırganı birbirinden kusursuzca ayırt etmeyi öğrenir.

### 5.2. Veri Sapmasını (Data Drift) Önleme Garantisi
Eğitim verisi üretilirken canlı sistemin kodundan farklı bir Python betiği kullanılırsa, eğitimde hesaplanan öznitelik ile canlıda hesaplanan öznitelik arasında ufak farklar oluşur ve model başarısız olur.
* **Tasarım İlkesi:** Eğitim sekanslarını çıkaran fonksiyon ile canlı savunma sisteminin kullandığı fonksiyon **birebir aynı dosyadır:** [`agents/ml/features.py`](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/agents/ml/features.py) içerisindeki `extract_step_features` ve `build_temporal_sequence`. Veri uyumsuzluğu riski sıfırdır.

---

## 6. Eğitim, Doğrulama ve Test Ayrımı (Genelleme ve Zero-Day)

Bir yapay zeka modelinin başarısı, eğitimde ezberlediği kalıpları değil; **daha önce hiç görmediği yeni saldırı araçlarını ne kadar doğru tespit ettiğiyle** ölçülür.

### 6.1. Veri Kümeleri Bölümleme Stratejisi

| Veri Kümesi | Oran | Kullanım Amacı | Tasarım Kuralı |
| :--- | :---: | :--- | :--- |
| **Eğitim (Train)** | %70 | Model ağırlıklarının öğrenilmesi | Standart saldırı parametreleri ve temel araçlar kullanılır. |
| **Doğrulama (Val)** | %15 | Erken durdurma (Early Stopping) ve hiperparametre ayarı | Farklı rastgele tohumlar (seed) ve farklı zaman pencereleri. |
| **Test (Held-out Test)** | %15 | Nihai akademik başarımın ölçülmesi | **Eğitimde hiç kullanılmamış araçlar ve görülmemiş parametre varyantları!** |

### 6.2. Görülmemiş Araçlar ile Sıfırıncı Gün (Zero-Day) Testi
Modelin araç ezberlemesini önlemek için Test kümesinde araç rotasyonu uygulanır:
* **DoS Testi:** Model eğitimde `k6` ve özel HTTP flood ile eğitilir; test kümesinde ise sunucuyu yavaş bağlantıyla kilitleyen `slowhttptest` (Slowloris) aracıyla sınanır.
* **Tarama Testi:** Model eğitimde `ffuf` dizin fuzzer'ı ile eğitilir; test kümesinde ise `Nikto` veya `sqlmap`'in karmaşık zafiyet problarıyla sınanır.
* **Kaba Kuvvet Testi:** Model eğitimde standart parola listesiyle eğitilir; test kümesinde değişken gecikmeli (yüksek jitter'lı) SQLi Auth bypass payloadları ile sınanır.

### 6.3. Önerilen Veri Kümesi Boyutu
CyberHybridNet sinir ağının (1D-CNN + BiLSTM + Attention) aşırı öğrenmeye (overfitting) düşmeden kararlı genelleme yapabilmesi için:
* 6 sınıfın her biri için **3.000 ila 5.000 adet** sekans tensörü (`8 adım x 24 öznitelik`).
* Toplam veri büyüklüğü: **18.000 – 30.000 sekans tensörü** (yaklaşık 10 - 25 MB boyutunda sıkıştırılmış `.npz` dosyası).
* Bu veri boyutu, RTX 4050 / modern GPU üzerinde 30-60 saniyede eğitilebilecek kadar hafiftir ve akademik bir tez için son derece zengin bir istatistiksel çeşitlilik sunar.

---

## 7. Yeni Saldırı Ekleme Mimarisi (Modüler Eklenti Yapısı)

Jüri veya tez danışmanı gelecekte *"Sisteme yeni bir saldırı türü (örneğin API Kazıma / Scraping veya Slowloris) ekleyebilir miyiz?"* diye sorduğunda sistemin tıkanmaması için **modüler senaryo yapısı** tasarlanmıştır:

```
simulations/scenarios/
  ├── normal_traffic.yaml
  ├── dos_pulsating.yaml
  ├── bruteforce_sqli.yaml
  ├── scanning_owasp.yaml
  ├── malware_c2.yaml
  └── [YENİ] api_scraping.yaml   <── Sadece 1 dosya eklenir!
```

### Yeni Senaryo Ekleme Adımları:
1. **Senaryo Dosyası Tanımlama (`api_scraping.yaml`):**
   ```yaml
   name: "api_scraping"
   target_endpoint: "/orders"
   tool: "custom_python"
   traffic_profile:
     rps: 15
     unique_ips: 1
     dwell_time_jitter: 0.05
     headers:
       User-Agent: "Python-Scraper/1.0"
   ground_truth_label: "SCANNING"  # Veya yeni bir sınıf: SCRAPING
   ```
2. **Yürütme:** Simülatör yöneticisi (`scenario_runner.py`), yeni YAML dosyasını okuyarak konteyner içerisinde ilgili aracı otomatik olarak başlatır.
3. **Etiketleme ve Eğitim:** Veri boru hattı (`dataset_builder.py`) bu senaryonun IP'sini ve zaman damgasını otomatik okuyarak yeni eğitim tensörlerine dönüştürür.

---

## 8. Riskler, Açık Sorular ve Aşamalı Uygulama Planı

### 8.1. Riskler ve Mühendislik Önlemleri
1. **Disk Alanı Şişmesi:** Yüksek hızlı testlerde Nginx log dosyası (`access.json.log`) dakikada yüzbinlerce satır üreterek diski doldurabilir.  
   *Önlem:* Her simülasyon koşusu tamamlandığında loglar ayrıştırılıp tensöre çevrilecek ve ham log dosyası sıfırlanacaktır (`truncate`).
2. **Docker Ağ Darboğazı:** Tek bir makinede 500+ RPS yük testi yapıldığında Docker sanal köprüsü paket düşürebilir.  
   *Önlem:* Saldırı simülasyonları 50 - 150 RPS aralığında tutulacaktır; L7 DoS tespiti için bu hız sunucu kapasitesine kıyasla fazlasıyla yeterlidir.
3. **Sınıf Dengesizliği (Class Imbalance):** Meşru trafik logları saldırı loglarından çok daha fazla üretilebilir.  
   *Önlem:* Veri kümesi derleyicisi, her sınıftan eşit sayıda (örn. tam 3.000 sekans) örnek alarak dengeli bir dağılım (stratified sampling) oluşturacaktır.

### 8.2. Aşamalı Uygulama Planı (Roadmap)
* **1. Aşama (Temel):** Gerçek mikroservis uç noktalarını (`/auth/login`, `/orders`, `/orders/export`) hedefleyen gerçekçi `k6` meşru müşteri senaryolarının yazılması.
* **2. Aşama (Saldırı Araçları):** `attacker-suite` Docker konteynerinin hazırlanması; Hydra, ffuf, slowhttptest ve Python malware betiğinin kurulması.
* **3. Aşama (Veri Hattı):** Nginx loglarından `X-Forwarded-For` ve zaman damgasıyla otomatik etiketleme yapan ve `features.py` üzerinden `.npz` sekans tensörü üreten `dataset_builder.py` betiğinin yazılması.
* **4. Aşama (Model Eğitimi):** Yeni veri kümesi üzerinde CyberHybridNet'in eğitilmesi ve görülmemiş test araçlarıyla (Zero-day senaryoları) genelleme başarısının doğrulanması.

---

## 9. En Önemli 5 Karar ve Jüriye Sunulacak Açık Sorular

1. **Karar 1 (Model Kısıtı):** Klasik makine öğrenmesi (Random Forest vb.) elenmiş; tüm öğrenme ve sınıflandırma yükü projenin özgün modeli olan **CyberHybridNet (1D-CNN + BiLSTM + Tek Başlı Dikkat)** üzerine kurulmuştur.
2. **Karar 2 (IP Simülasyonu):** Docker üzerinde yüzlerce farklı IP simüle edebilmek için Nginx'in `real_ip_header X-Forwarded-For` mekanizması doğrulanmış; savunma ajanının da aynı başlığı okuduğu teyit edilerek tek konteynerden çoklu kaynak IP üretimi kesinleştirilmiştir.
3. **Karar 3 (Etiketleme Yöntemi):** Tüm sunucu pencerelerine toptan etiket yapıştırma hatası terk edilmiş; **IP merkezli (istemci bazlı) etiketleme** seçilerek saldırı anında bile meşru kullanıcıların doğru etiketlenmesi güvenceye alınmıştır.
4. **Karar 4 (Genelleme ve Zero-Day Ayrımı):** Modelin araç ezberlemesini önlemek için test kümesinde eğitimde hiç görülmemiş araçlar (eğitimde `k6/ffuf`, testte `slowhttptest/Nikto/sqlmap`) kullanılacaktır.
5. **Açık Soru / Danışman Kararı:** Hoca, mevcut 6 sınıfa (`NORMAL`, `FLASH_CROWD`, `DOS`, `BRUTEFORCE`, `SCANNING`, `MALWARE`) ek olarak 7. bir sınıf olarak **"API_SCRAPING"** (Veri Kazıma) veya **"SLOW_L7_DOS"** (Slowloris) gibi bağımsız yeni bir sınıf görmek istiyor mu, yoksa mevcut 6 sınıf derinleştirilerek yeterli midir? (Tasarımımız her iki seçeneği de tek bir YAML ekleyerek destekleyecek esnekliktedir).
