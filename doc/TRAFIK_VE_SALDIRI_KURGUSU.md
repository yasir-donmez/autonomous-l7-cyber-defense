# L7 Trafik, Saldırı ve Veri Üretimi Kurgusu (Sıfırdan Temiz Mimari)

> **Belge Amacı:** Kod düzenlemelerine ve model eğitimine geçmeden önce; normal trafik, saldırı sınıfları, gerçek araç sürücüleri, isimlendirme kuralları ve sızıntısız (zero data leakage) veri kümesi bölme stratejisini sıfırdan, gerçekçi ve akademik savunmaya tam hazır biçimde tanımlamak.

---

## 1. Kapsam ve Dürüst Sistem Sınırları

Bu sistem, mikroservislerin önünde duran **Katman 7 (HTTP) Ağ Geçidi** erişim logları (`access.json.log`) üzerinden istemci bazlı zamansal trafik analizi yapan bir **otonom L7 siber tespit ve müdahale mimarisi**dir.

| Kapsam İçi (Sistemin Gerçekten Yaptığı) | Kapsam Dışı (İddia Edilmeyen) |
|---|---|
| HTTP istek hızı, zamanlama düzenliliği (CV), durum kodu dağılımı (`2xx`, `401`, `404`, `408`, `5xx`), URI/gövde imza analizi, yanıt boyutu (`bytes_sent`) ve tekil kaynak oranı üzerinden **L7 davranışsal sınıflandırma** | L2/L3/L4 ağ paket seviyesi saldırılar (SYN Flood, UDP Amplification, ARP Spoofing) |
| Ağ Geçidi üzerinden dinamik IP engelleme (`deny`), hız sınırlama (`rate_limit`) ve izole etme (`isolate`) | Uç nokta antivirüsü (EDR/AV) veya ikili dosya (binary/executable) statik/dinamik zararlı analizi |

**Temel İlke:** Her sınıf adı, her senaryo dosyası ve her teknik açıklama, Ağ Geçidi erişim loglarında somut olarak bıraktığı gerçek izle **birebir örtüşmelidir**. Loglarda karşılığı olmayan veya sahte parametrelerle yapay olarak ayrıştırılmış hiçbir senaryo yer almaz.

---

## 2. Temiz 6 Sınıf Taksonomisi (Eski → Yeni Eşleme ve MITRE ATT&CK)

| Sınıf İndeksi | Yeni Sınıf Adı | Eski Adı | Teknik Tanım (HTTP Log Gerçeği) | MITRE ATT&CK | Varsayılan Savunma Eylemi |
|---|---|---|---|---|---|
| `0` | `NORMAL` | `NORMAL` | Olağan e-ticaret müşteri gezintisi, JWT'li sipariş, nadir insan hataları (`404`/`401`) ve altyapı sağlık kontrolleri | — | `observe` |
| `1` | `FLASH_CROWD` | `FLASH_CROWD` | Çok sayıda meşru istemcinin kampanya/indirim anında oluşturduğu dağıtık, düşük hata oranlı yoğun trafik | — | `observe` |
| `2` | `L7_DOS` | `DOS` | Tek kaynaktan (`DoS`) veya çoklu kaynaktan (`DDoS`) uygulama katmanı HTTP Flood ve Slowloris soket tüketimi | `T1499.002`, `T1499.003` | `rate_limit` / `block_at_gateway` |
| `3` | `BRUTE_FORCE` | `BRUTEFORCE` | `/auth/login` uç noktasına yönelik sözlük saldırısı, sızdırılmış kimlik bilgisi denemesi ve low-and-slow parola püskürtme | `T1110.001`, `T1110.003`, `T1110.004` | `block_at_gateway` |
| `4` | `WEB_SCAN` | `SCANNING` | Gizli dizin/dosya fuzzing, OWASP zafiyet taraması (Path Traversal, XSS, SQLi probing) ve otomatik SQLi keşif taraması | `T1595.002`, `T1595.003`, `T1190` | `block_at_gateway` |
| `5` | `C2_EXFIL` | `MALWARE` | Sabit/düşük jitter periyotlu C2 komuta-kontrol haberleşmesi (`beaconing`) ve hassas uç noktadan toplu veri sızdırma | `T1071.001`, `T1041` | `isolate` |

### İsimlendirme Değişikliklerinin Gerekçesi
1. **`MALWARE` → `C2_EXFIL`:** Sistem ikili zararlı yazılım (EXE/ELF) incelemez; ağ geçidinde **periyodik C2 haberleşmesini ve toplu veri sızdırmayı** yakalar. `C2_EXFIL` adı jüri önünde tam olarak yapılan işi ifade eder.
2. **`DOS` → `L7_DOS`:** Ağ/taşıma katmanı (SYN/UDP) DoS ile karıştırılmaması için uygulama katmanı vurgulanır. Tek IP (`dos_*`) ve çoklu IP (`ddos_*`) senaryoları dosya adında da birbirinden net ayrılır.
3. **`BRUTE_FORCE` ile `WEB_SCAN` Ayrımı:** Eski yapıdaki `bruteforce_sqli` hem brute-force hem SQLi'yi aynı anda üreterek iki sınıfı birbirine karıştırıyordu. Yeni kurguda **SQLi yükleri `WEB_SCAN` sınıfına**, saf kimlik doğrulama saldırıları (`401` odaklı) ise **`BRUTE_FORCE` sınıfına** aittir.
4. **`api_scraping_sample.yaml` Dosyasının Kaldırılması:**
   - Adındaki `_sample` eki geçici deneme görüntüsü veriyordu.
   - İçinde *"sıfır kod değişikliği kanıtı"* yazmasına rağmen `python_driver.py` içinde `if "scraping"` özel bloğu bulunuyordu.
   - Çoğunlukla `200 OK` ve `/orders/export` döndüğü için `SCANNING` (404/zafiyet keşfi) sınıfının istatistiksel dağılımını bozuyordu. Bu nedenle temiz kurgudan tamamen çıkarılır.

---

## 3. Meşru Trafik Tasarımı (`NORMAL` ve `FLASH_CROWD`)

### 3.1. `normal_ecommerce.yaml` (`NORMAL`)
Eski yapıdaki sabit aralıklar (`random.uniform`) ve `asyncio.gather` ile oluşan yapay toplu dalgalar kaldırılır. Her istemci oturumu **bağımsız asenkron işçi** olarak çalışır ve varış aralıkları gerçekçi **Poisson / Üstel dağılım (`random.expovariate`)** ile üretilir.

Kod ve dokümantasyon birebir uyumlu **4 gerçekçi persona** tanımlanır:

| # | Persona | Pay | Gerçekçi HTTP Akışı | Beklenen Durum Kodları | Neden Önemli? |
|---|---|---|---|---|---|
| 1 | `catalog_browser` | %55 | `GET /orders` (çeşitli sayfalama/filtre parametreleriyle), aralarda `1.5–4.0s` insan düşünme süresi | `200 OK` | Temel olağan gezinme trafiği |
| 2 | `authenticated_buyer` | %25 | `POST /auth/login` (gerçek JWT alır) → `GET /orders` → `POST /orders` (`Authorization: Bearer <jwt>`, çeşitli ürün/adet/fiyat) | `200 OK` | Normal `POST` ve ödeme servisi zincirinin meşru örneği |
| 3 | `imperfect_customer` | %13 | • **%7 Kırık Link:** `GET /orders` → `GET /orders/item-<n>` (bulunamayan/eski ürün)<br>• **%6 Hatalı Şifre:** `POST /auth/login` (1–2 kez yanlış şifre) → ardından doğru şifre ile giriş | `200`, nadir `404`, nadir `401` | Modelin 1–2 insan kaynaklı `404` veya `401` görünce yanlış alarm vermesini engeller |
| 4 | `health_monitor` | %7 | `GET /health` (`Prometheus/2.45.0`, `Docker-Healthcheck/1.0`, `UptimeRobot/2.0`) | `200 OK` | Düzenli ama tehdit olmayan altyapı botunun `C2_EXFIL` ile karışmamasını sağlar |

### 3.2. `flash_crowd_campaign.yaml` (`FLASH_CROWD`)
* **Katılımcı Yapı:** 35–40 bağımsız meşru IP (`198.51.100.10–49`).
* **Davranış:** Eski tekdüze `GET /orders` döngüsü yerine gerçek kampanya davranışı: ~%75 hızlı katalog/ürün sorgusu (`GET /orders`), ~%20 kampanya giriş + sipariş (`POST /auth/login` + `POST /orders`), ~%5 nadir kırık link/hatalı giriş (< %2 toplam hata oranı).
* **Ayırt Edici Sinyal:** Toplam sunucu RPS'i yüksektir, ancak tekil IP başına hız makuldür ve **en baskın tek IP'nin toplam trafikteki payı < %5** düzeyindedir (buna karşılık `L7_DOS`'ta tek IP veya küçük bir botnet payı domine eder).

---

## 4. Saldırı Senaryoları Kurgusu (Hibrit: 5 Gerçek Araç + Python, Toplam 14 Temiz Senaryo)

Gerçek siber güvenlik araçları (`k6`, `slowhttptest`, `hydra`, `ffuf`, `sqlmap`) **hibrit yapının omurgasıdır**; böylece jüri *"kendi yazdığın saldırıyı kendin yakalamışsın"* itirazında bulunamaz. Araçların doğrudan üretemediği veya simetrik çapraz-araç eğitim temsili gerektiren varyantlar (`dos_http_flood_single`, `dos_slowloris_python`, `bruteforce_credential_stuffing`, `bruteforce_password_spray`, `scan_owasp_probes`, `c2_*`) Python asenkron motoru ile üretilir.

> **Simetrik Çapraz-Araç Genelleme İlkesi (Seçenek A Veri Kapsamı İyileştirmesi):** İlk eğitim turunda `dos_slowloris_slowhttptest` yalnızca Hold-Out Test kümesinde tutulduğu için `train.npz` içinde HTTP `408` örneği hiç bulunmuyordu (`0` adet `408`). Bunu sızıntı yapmadan çözmek için `WEB_SCAN` sınıfındaki başarılı kurgu (`scan_owasp_probes` [Python, Eğitim] → `scan_sqli_sqlmap` [Harici Araç, Hold-Out Test]) `L7_DOS` sınıfına da simetrik biçimde uygulanmıştır: eğitim/doğrulama kümeleri yavaş soket tüketimini Python motoru (`dos_slowloris_python`) üzerinden öğrenirken, C tabanlı harici **`slowhttptest`** aracı (`dos_slowloris_slowhttptest`) **%100 görülmemiş Hold-Out Test** kümesinde izole kalır. Ek olarak, hız kısayolu öğrenmesini engellemek amacıyla `bruteforce_credential_stuffing` 3 kademeli hız profiliyle (`jitter: 0.15–1.15s`) çeşitlendirilmiş ve `c2_beaconing_exfil` sabit periyot aralığı (`0.65–1.15s`) genişletilmiştir (`bruteforce_password_spray` ve `c2_stealth_exfil` %100 Hold-Out Test olarak korunmuştur).

| # | Senaryo Dosyası | Sınıf | Araç / Motor | IP Modu & Havuz | Gerçekçi Davranış & Hedef | Ağ Geçidi `access.json.log` İzi | Veri Bölme Rolü |
|---|---|---|---|---|---|---|---|
| 1 | `normal_ecommerce.yaml` | `NORMAL` | Python (`normal_traffic.py`) | 45 IP (`198.51.100.10–54`) | 4 persona, Poisson varışları, JWT akışı, nadir 401/404 | Düşük RPS, karışık 200 + nadir 401/404, CV yüksek | Train / Val / Test *(IP Grup)* |
| 2 | `flash_crowd_campaign.yaml` | `FLASH_CROWD` | Python (`normal_traffic.py`) | 35 IP (`198.51.100.10–44`) | Kampanya izdihamı (%75 gezinti, %20 sipariş, %5 hata) | Yüksek toplam RPS, düşük tekil IP payı, 2xx baskın | Train / Val / Test *(IP Grup)* |
| 3 | `dos_http_flood_single.yaml` | `L7_DOS` | Python | **1 IP x 6 Tekrar** (`203.0.113.10–15`) | Tek kaynaktan dalgalı HTTP flood (GET + ağır POST + cache-buster) | Tek IP'de aşırı `req_rate`, `peak_5s`, yüksek `global_ip_share`, %45 POST | Train / Val / Test *(IP Grup)* |
| 4 | `ddos_http_flood_k6.yaml` | `L7_DOS` | **`k6`** | **8 IP** (`203.0.113.20–27`) | Çoklu kaynaktan dağıtık L7 HTTP flood (`k6` VU havuzu) | 8 saldırgan IP'de yüksek toplam `req_rate`, yüksek `k6` hızı | Train / Val / Test *(IP Grup)* |
| 5 | `dos_slowloris_python.yaml` | `L7_DOS` | Python | **6 IP** (`203.0.113.40–45`) | Kısmi HTTP başlıklarını kapatmadan bekletip Ağ Geçidi `client_header_timeout` tüketir | `status: 408`, yüksek `avg_latency` (`~5.0s`), düşük byte | Train / Val / Test *(IP Grup)* |
| 6 | `dos_slowloris_slowhttptest.yaml` | `L7_DOS` | **`slowhttptest`** | Konteyner IP x 2 Tekrar | Yavaş kısmi HTTP başlıklarıyla Ağ Geçidi soketlerini meşgul tutma | `status: 408`, yüksek `request_time` (`~5s`), bağlantı zaman aşımı | **Hold-Out Test (Görülmemiş Araç)** |
| 7 | `bruteforce_dictionary_hydra.yaml` | `BRUTE_FORCE` | **`hydra`** | 6 IP (`198.51.100.70–75`) | `/auth/login` form-urlencoded sözlük saldırısı | Yoğun `POST /auth/login`, yüksek `status_401_ratio` | Train / Val / Test *(IP Grup)* |
| 8 | `bruteforce_credential_stuffing.yaml` | `BRUTE_FORCE` | Python | 10 IP (`198.51.100.80–89`) | 3 kademeli hız profili (`jitter: 0.15–1.15s`) ile `/auth/login` kimlik denemeleri (SQLi yok) | Kesintisiz `POST /auth/login` → `401`, düşük-yüksek RPS yelpazesi | Train / Val / Test *(IP Grup)* |
| 9 | `bruteforce_password_spray.yaml` | `BRUTE_FORCE` | Python | 8 IP (`198.51.100.90–97`) | **Low-and-Slow:** IP başına 0.65–1.40s jitter ile yaygın şifreleri hesaplara sırayla dener | Düşük RPS'e rağmen kesintisiz `status_401_ratio` ve `post_ratio` | **Hold-Out Test (Görülmemiş Varyant)** |
| 10 | `scan_directory_ffuf.yaml` | `WEB_SCAN` | **`ffuf`** | 6 IP (`192.0.2.10–15`) | 60+ yolluk genişletilmiş gizli dizin/dosya/yedek taraması (`/.env`, `/.git`, `.bak`, vb.) | Yüksek `status_404_ratio`, yüksek `unique_paths_ratio` ve `unique_404_ratio` | Train / Val / Test *(IP Grup)* |
| 11 | `scan_owasp_probes.yaml` | `WEB_SCAN` | Python | 10 IP (`192.0.2.20–29`) | Çeşitlendirilmiş Path Traversal, XSS ve SQLi query + POST body tarama probları | Yüksek `sqli_score_max`, `xss_score_max`, `traversal_score_max`, özel karakter oranı | Train / Val / Test *(IP Grup)* |
| 12 | `scan_sqli_sqlmap.yaml` | `WEB_SCAN` | **`sqlmap`** | 4 IP (`192.0.2.30–33`) | `/orders` ve `/auth/login` üzerinde otomatik SQLi zafiyet keşif/probe taraması | Çok yüksek `sqli_score_max`, `uri_entropy_avg`, `special_char_ratio_avg` | **Hold-Out Test (Görülmemiş Araç)** |
| 13 | `c2_beaconing_exfil.yaml` | `C2_EXFIL` | Python | 14 IP (`172.28.0.50–63`) | Masum görünümlü `/orders?sync=<16hex>&v=2` sabit periyotlu (`0.65–1.15s` IP aralığı) + `/orders/export` veri çekişi | Düşük `cv` (< 0.10), yüksek `beacon_score`, yüksek `avg_bytes_sent`, `sens_hits_norm` | Train / Val / Test *(IP Grup)* |
| 14 | `c2_stealth_exfil.yaml` | `C2_EXFIL` | Python | 8 IP (`172.28.0.70–77`) | Daha yavaş (`1.6s`) periyotlu düşük-jitter C2 + seyrek `/orders/export` veri sızdırma | Uzun zaman penceresinde düşük `cv` ve yüksek `avg_bytes_sent` | **Hold-Out Test (Görülmemiş Periyot)** |

---

## 5. Sürücülerde ve Servislerde Düzeltilecek Gerçekçilik Hataları

1. **`slowhttp_driver.py` (Kritik Hata Düzeltmesi):**
   - Eski koddaki `-k "X-Forwarded-For: ..."` parametresi hatalıdır (`slowhttptest`'te `-k` HTTP pipeline tekrar sayısıdır, özel header bayrağı değildir).
   - Yeni kurguda `slowhttptest` geçerli bayraklarla (`-H -c <conn> -i 10 -r 40 -t <method> -u <url> -l <dur> -g -o <csv_prefix>`) çalıştırılır.
   - Bu sırada Ağ Geçidi loglarına simülasyon konteynerinin gerçek IP'si düşeceği için `ScenarioRunner` / `run_simulation.py` bu gerçek konteyner IP'sini manifestoya dinamik `attacker_ips` olarak kaydeder (arka plan normal trafiği `X-Forwarded-For` ile `198.51.100.x` havuzundan ayrıldığı için çakışma olmaz).
   - İstatistikler sabit sayı uydurmak yerine `slowhttptest`'in `-g` CSV özet dosyasından ve hata durumunu yutmayan süreç kontrolünden okunur.
2. **`sqlmap_driver.py` (Sahte İstatistiklerin Kaldırılması):**
   - Eski sabit `25` (`200: 20`, `404: 5`) uydurma sayıları kaldırılır.
   - `sqlmap` çıktısından ve/veya Ağ Geçidi log penceresinden gerçek istek sayısı ve durum dağılımı okunur; başarısızlıkta sessizce yutmak yerine açıkça raporlanır.
   - Hem senaryo adı hem açıklaması dürüstçe *"SQLi Zafiyet Keşif/Probe Taraması"* olarak konumlandırılır.
3. **`hydra_driver.py` (Gerçek Sayaç ve Sözlük İyileştirmesi):**
   - Eski sabit `attempts = 24` yerine gerçek `len(users) * len(passwords)` (veya Hydra durana kadarki gerçek deneme) kullanılır.
   - Parola listesi yalnızca başarısız parolalardan veya sonda tek geçerli paroladan oluşacak şekilde düzenlenir ki Hydra ilk satırda şifreyi bulup 2 istekte durmasın (gerçek bir 401 brute-force fırtınası üretsin).
4. **`ffuf_driver.py` (Gerçekçi Kelime Listesi):**
   - Eski 16 satırlık küçük liste yerine ~60–80 gerçekçi hassas dosya/dizin/yedek yolu (`.env`, `.git/HEAD`, `wp-config.php.bak`, `actuator/heapdump`, `swagger-ui.html`, vb.) kullanılır; JSON çıktısındaki gerçek durum kodları okunur.
5. **`c2_*` (`python_driver.py`):**
   - Eski `?beacon=heartbeat` gibi yapay kelimeler ve var olmayan `/auth/tokens` 404 çağrısı **tamamen kaldırılır**.
   - İstekler normal tarayıcı/istemci User-Agent'ı ve masum görünümlü `/orders?sync=<16hex>&v=2` parametresi taşır; sızdırma ise yalnızca gerçekte var olan `/orders/export` üzerinden yapılır. Böylece model URL'deki sahte bir kelimeyi ezberlemek yerine **gerçek ağ davranışını** (düşük CV + yüksek `avg_bytes_sent`) öğrenir.
6. **`normal_traffic.py` & `run_simulation.py` (Manifest Eşleşmesi):**
   - `run_simulation.py`'de manifestoya yalnızca `BENIGN_IP_POOL[:15]` yazılırken arka plan trafiğinin 45 IP kullanması hatası giderilir; tüm aktif `BENIGN_IP_POOL` manifestoya yazılır.

---

## 6. Sızıntısız Veri Bölme Stratejisi (Zero Data Leakage)

Eski `splitter.py` + `dataset_builder.py` yapısındaki en ciddi akademik sorun, aynı IP'den `stride=1` ile üretilen ve %87.5 oranında örtüşen ardışık pencerelerin rastgele `train / val / test` kümelerine karıştırılmasıydı. Bu durum **doğrudan veri sızıntısına (data leakage)** ve gerçeği yansıtmayan yapay yüksek test skorlarına yol açar.

Yeni bölme protokolü iki katmanlı **Katmanlı Grup Bölmesi (Stratified Group Split)** uygular:

1. **Katman 1 — Görülmemiş Araç ve Teknikler (%100 Hold-Out Test):**
   - Aşağıdaki 4 senaryodan gelen tüm sekanslar **hiçbir eğitim veya doğrulama adımında görülmemek üzere** doğrudan `test.npz`'ye ayrılır:
     - `dos_slowloris_slowhttptest` *(görülmemiş DoS aracı ve soket tüketim tekniği)*
     - `bruteforce_password_spray` *(görülmemiş low-and-slow brute-force varyantı)*
     - `scan_sqli_sqlmap` *(görülmemiş otomatik SQLi tarama aracı)*
     - `c2_stealth_exfil` *(görülmemiş yavaş C2 beaconing periyodu)*
2. **Katman 2 — Grup Bütünlüklü %70 / %15 / %15 Ayrımı:**
   - Geri kalan senaryoların her biri `grup = (scenario_name, round_or_run_id, client_ip)` bazında gruplanır.
   - Aynı gruptaki tüm ardışık/örtüşen sekanslar **bölünmeden tek parça olarak** Train (%70), Validation (%15) veya Test (%15) kümesine atanır.
   - Böylece aynı istemcinin aynı saldırı oturumundaki pencereleri asla hem `train` hem `val`/`test` içinde yer almaz.
3. **Sızıntısız Normalizasyon:**
   - Z-score (`mean`, `std`) parametreleri **yalnızca `train.npz`** üzerinden hesaplanıp `norm_stats.npz` dosyasına yazılır; `val.npz` ve `test.npz` üzerinde istatistik hesaplanmaz.

---

## 7. Uygulama Planı (Adım 1 → Adım 2 → Adım 3)

1. **Adım 1 (Bu kurgunun kodlanması):**
   - `simulation/scenarios/` altındaki eski dosyalar temizlenip yukarıdaki **14 yeni senaryo** yazılır (`api_scraping_sample.yaml` kaldırılır).
   - `simulation/normal_traffic.py`, `simulation/drivers/*.py`, `simulation/scenario_runner.py`, `simulation/run_simulation.py`, `simulation/pipeline/labeler.py` ve `simulation/pipeline/splitter.py` bu belgeye göre güncellenir.
   - Gerekirse `gateway/nginx.conf` ve `services/` üzerinde küçük doğrulamalar yapılır.
2. **Adım 2 (Diğer kodların yeni taksonomiyle hizalanması):**
   - `agents/` (`model.py`, `features.py`, `behavior.py`, `diagnostician.py`, `verifier.py`, `responder.py`, `main.py`, `config.py`), `dashboard/`, `tests/` yeni sınıf isimlerine (`L7_DOS`, `BRUTE_FORCE`, `WEB_SCAN`, `C2_EXFIL`) geçirilir ve `ruff` uyarıları temizlenir.
3. **Adım 3 (Model eğitimi ve doğrulama):**
   - Docker Compose ortamında tam simülasyon çalıştırılır, sızıntısız veri seti üretilir, `CyberHybridNet` eğitilir ve test metrikleri doğrulanır; ardından kök `README.md` güncellenir.
