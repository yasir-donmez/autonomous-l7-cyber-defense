# 4. TRAFİK SİMÜLASYONU VE VERİ SETİ TASARIMI

Güvenilir bir derin öğrenme tabanlı saldırı tespit modeli oluşturabilmek için yalnızca yapay rastgele sayılar üretmek yerine, gerçek bir HTTP ağ geçidi ve mikroservis yığını üzerinden akan gerçekçi trafik izlerinden veri elde etmek gerekmektedir [5], [6]. Bu bölümde; tanımlanan altı kanonik L7 trafik sınıfı, Poisson dağılımlı dört personalı normal trafik üreteci, beş gerçek güvenlik/yük aracı ile Python motorunu birleştiren 14 senaryolu simülasyon altyapısı, 24 boyutlu öznitelik çıkarım motoru ve sıfır grup sızıntılı veri bölme protokolü açıklanmaktadır.

## 4.1. Altı Sınıflı L7 Trafik Taksonomisi

Sistemde tüm telemetri akışları ve model tahminleri altı kanonik sınıf üzerinden temsil edilmektedir. Sınıf adları, ağ geçidi erişim loglarında somut olarak gözlemlenen protokol izleriyle birebir örtüşecek şekilde belirlenmiştir. İkili zararlı yazılım (*binary malware*) analizi yerine ağ geçidindeki periyodik komuta-kontrol ve veri çekimi davranışını ifade etmek üzere `C2_EXFIL`, taşıma katmanı saldırılarından ayırmak için `L7_DOS`, saf kimlik doğrulama saldırıları için `BRUTE_FORCE` ve dizin/zafiyet taramaları için `WEB_SCAN` adları kullanılmıştır. 14 senaryolu hibrit trafik ve saldırı ekosistemi ile ağ geçidi JSON loglama akışı Şekil 4.1'de; altı sınıfın teknik tanımları ve varsayılan savunma eylemleri ise Tablo 4.1'de özetlenmektedir.

![Şekil 4.1. 14 senaryolu hibrit L7 trafik, saldırı ekosistemi ve ağ geçidi loglaması](../sekiller/sekil_4_1_trafik_ekosistemi.png)

Tablo 4.1. Altı kanonik L7 trafik sınıfı ve varsayılan savunma eylemleri

| İndeks | Sınıf Adı | Teknik Tanım (HTTP Log Gerçeği) | MITRE ATT&CK | Varsayılan Eylem |
|---:|---|---|---|---|
| 0 | `NORMAL` | 4 personalı Poisson müşteri trafiği, JWT'li sipariş, nadir `401`/`404` | — | `observe` |
| 1 | `FLASH_CROWD` | Çok sayıda meşru istemcinin kampanya izdihamı (düşük hata ve düşük tekil IP payı) | — | `observe` |
| 2 | `L7_DOS` | Tek/çok kaynaklı HTTP Flood ve Slowloris (`408`) soket tüketimi | `T1499.002`, `T1499.003` | `block_at_gateway` / `rate_limit` |
| 3 | `BRUTE_FORCE` | `/auth/login` sözlük saldırısı, credential stuffing ve password spraying | `T1110.001`, `T1110.003`, `T1110.004` | `block_at_gateway` |
| 4 | `WEB_SCAN` | Dizin fuzzing (`404`) ile OWASP Path Traversal, XSS ve SQLi taramaları | `T1595.002`, `T1595.003`, `T1190` | `block_at_gateway` |
| 5 | `C2_EXFIL` | Düşük jitter periyodik C2 beaconing ve `/orders/export` veri çekişi | `T1071.001`, `T1041` | `block_at_gateway` |

## 4.2. Meşru Müşteri Trafiği ve Flash Crowd Tasarımı

Meşru trafik üreteci (`simulation/normal_traffic.py`), `simulation/config.py` içinde RFC 5737 TEST-NET-2 standardına uygun olarak tanımlanan 45 adet dokümantasyon IP adresi (`198.51.100.10–54`) havuzunu kullanmaktadır [24]. Sabit aralıklı yapay döngüler yerine her oturum işçisi bağımsız asenkron bir görev olarak çalışmakta ve istekler arası bekleme süreleri üstel (*Poisson*) dağılımla (`random.expovariate`) üretilmektedir.

### 4.2.1. Dört Gerçekçi Müşteri Personası (`NORMAL`)

`normal_ecommerce.yaml` senaryosu ve arka plan trafiği, gerçek e-ticaret kullanıcılarının çeşitliliğini yansıtan dört farklı persona dağılımıyla çalışmaktadır:
1. **`catalog_browser` (%55):** Çeşitli kategori ve sayfa parametreleriyle ardışık `GET /orders` istekleri gönderir ve istekler arasında insan düşünme süresini yansıtan ortalama 1,8 saniyelik (0,5–4,0 s sınırları içinde) bekleme uygular.
2. **`authenticated_buyer` (%25):** Önce `POST /auth/login` ile gerçek bir JWT jetonu alır, ardından `GET /orders` ile listeyi görüntüler ve `Authorization: Bearer <jwt>` başlığıyla `POST /orders` sipariş akışını (ödeme servisi zinciri dahil) tamamlar.
3. **`imperfect_customer` (%13):** Gerçek kullanıcı hatalarını simüle eder. Yaklaşık %54 olasılıkla (toplam trafiğin %7'si) bulunmayan bir ürün yoluna (`/orders/item-<n>`) tıklayarak nadir `404` üretir; %46 olasılıkla (toplam trafiğin %6'sı) parolasını 1–2 kez hatalı girerek nadir `401` oluşturduktan sonra doğru parolayla giriş yapar. Bu persona, modelin meşru kullanıcıların tek tük `401` veya `404` hatalarında yanlış alarm üretmesini önlemek açısından kritik öneme sahiptir.
4. **`health_monitor` (%7):** `Prometheus/2.45.0`, `Docker-Healthcheck/1.0` ve `UptimeRobot/2.0` aracı başlıklarıyla periyodik `GET /health` istekleri gönderir. Bu sayede modelin, düzenli aralıklarla çalışan meşru altyapı izleme botlarını periyodik `C2_EXFIL` trafiğiyle karıştırmaması hedeflenmiştir.

### 4.2.2. Kampanya İzdihamı (`FLASH_CROWD`)

`flash_crowd_campaign.yaml` senaryosu, `NormalTrafficSimulator` sınıfının `flash_crowd` modunu 35 eşzamanlı bağımsız IP (`198.51.100.10–44`) ile çalıştırmaktadır [11]. Her işçi yaklaşık %75 oranında hızlı katalog sorgusu (`GET /orders?campaign=flash2026`), %20 oranında giriş ve sipariş akışı, %5 oranında ise nadir kırık link isteği üretir. Toplam sunucu yükü yüksek olmasına karşın her tekil IP'nin küresel trafik içindeki payı düşük kalmakta ve HTTP `2xx` yanıt oranı baskın olmaktadır.

## 4.3. Hibrit Saldırı Senaryoları ve Sürücü Mimarisi

Saldırı trafiğinin yalnızca tek bir özel betikle üretilmesi hâlinde modelin gerçek siber güvenlik araçlarının protokol davranışına genelleme yapamaması riski doğmaktadır. Bu nedenle `simulation/drivers/` altında ortak `BaseDriver` soyut sınıfından türeyen bir sürücü mimarisi kurulmuştur. `ScenarioRunner` (`simulation/scenario_runner.py`), `DRIVER_MAP` sözlüğü üzerinden YAML senaryosunun belirttiği aracı (`k6`, `slowhttptest`, `hydra`, `ffuf`, `sqlmap`, `python_custom` veya `normal_persona`) başlatır. Veri üretim boru hattında `is_concurrent = sc_cfg.category not in {"NORMAL", "FLASH_CROWD"}` koşuluyla saldırı kategorisindeki tüm senaryolarda `concurrent_normal_traffic=True` etkinleştirilerek arka planda 6 işçilik meşru müşteri trafiği eşzamanlı koşturulur; saf `NORMAL` ve `FLASH_CROWD` senaryoları ise kendi küresel trafik profillerini bozmamak için tek başına çalıştırılır.

Beş gerçek aracın yapılandırma detayları şöyledir:
- **`K6Driver` (`k6 v0.54.0`):** `ddos_http_flood_k6.yaml` senaryosu için dinamik bir JavaScript yük testi betiği oluşturur; 8 farklı IP'yi sanal kullanıcılara (`__VU % ips.length`) dağıtarak yüksek RPS'li dağıtık GET flood üretir ve `--summary-export` JSON çıktısından gerçek sayıları okur.
- **`SlowHttpDriver` (`slowhttptest`):** `dos_slowloris_slowhttptest.yaml` senaryosunda C tabanlı `slowhttptest` aracını `-H -c 120 -i 10 -r 6 -t GET -l 24 -g` bayraklarıyla çalıştırır [10]. Araç `X-Forwarded-For` başlığı göndermeyip konteynerin gerçek kaynak IP'sini kullandığı için sürücü `_detect_container_ip()` ile bu IP'yi tespit edip manifestoya kaydeder; CSV raporundan bağlantı ve kapanma sayılarını okur. Çevrimdışı veri etiketlemede bu IP zaman penceresi içinde `L7_DOS` olarak temiz biçimde ayrıştırılırken, canlı modda tek konteyner adresi korumalı altyapı listesinde (`ALLOWLIST`) yer alır.
- **`HydraDriver` (`THC-Hydra v9.5`):** `bruteforce_dictionary_hydra.yaml` senaryosunda 5 kullanıcı ve 18 hatalı paroladan oluşan listeyi `http-post-form` modülüyle `/auth/login` uç noktasına eşzamanlı 6 IP üzerinden uygular (kısa süreli yüksek yoğunluklu yapısı nedeniyle dengelenmiş veri kümesinde 9 eğitim ve 3 doğrulama olmak üzere 12 sekanslık temsile sahiptir).
- **`FfufDriver` (`ffuf v2.1.0`):** `scan_directory_ffuf.yaml` senaryosunda `.env`, `.git/HEAD`, `actuator/heapdump`, `wp-config.php.bak` ve `etc/passwd` yollarını içeren genişletilmiş 62 girdilik kelime listesini 3 turda (sorgu varyasyonlarıyla) 6 IP üzerinden tarar ve JSON raporunu ayrıştırır.
- **`SqlmapDriver` (`sqlmap`):** `scan_sqli_sqlmap.yaml` senaryosunda `/orders?id=1&category=electronics` üzerinde `--batch --flush-session --level 1 --risk 1` parametreleriyle 4 IP üzerinden otomatik SQLi keşif taraması yürütür.

`PythonDriver` ise gerçek araçların doğrudan kapsamadığı veya çapraz-araç genellemesi için simetrik eğitim temsili gereken senaryoları asenkron `httpx` istemcisiyle çalıştırır. Özellikle `c2_beaconing_exfil` ve `c2_stealth_exfil` senaryolarında URL içinde `?beacon=heartbeat` gibi yapay anahtar kelimeler kesinlikle kullanılmamış; masum görünümlü `/orders?sync=<16hex>&v=2` yoklamaları ile `/orders/export` veri çekişleri standart tarayıcı başlıkları altında birleştirilmiştir. Tablo 4.2'de toplam 14 YAML senaryosunun tam dökümü sunulmaktadır.

Tablo 4.2. 14 senaryolu hibrit simülasyon kataloğu ve veri bölme rolleri

| # | Senaryo Adı | Sınıf | Motor / Araç | IP Sayısı / Mod | Veri Bölme Rolü |
|---:|---|---|---|---|---|
| 1 | `normal_ecommerce` | `NORMAL` | `normal_persona` | 45 IP (Dağıtık) | Train / Val / Test (Grup) |
| 2 | `flash_crowd_campaign` | `FLASH_CROWD` | `normal_persona` | 35 IP (Dağıtık) | Train / Val / Test (Grup) |
| 3 | `dos_http_flood_single` | `L7_DOS` | `python_custom` | 1 IP × 6 Tekrar | Train / Val (Grup) |
| 4 | `ddos_http_flood_k6` | `L7_DOS` | `k6` | 8 IP (Dağıtık) | Train / Val (Grup) |
| 5 | `dos_slowloris_python` | `L7_DOS` | `python_custom` | 6 IP (Dağıtık) | Train / Val (Grup) |
| 6 | `dos_slowloris_slowhttptest` | `L7_DOS` | `slowhttptest` | Konteyner IP × 2 | **Hold-Out Test** |
| 7 | `bruteforce_dictionary_hydra` | `BRUTE_FORCE` | `hydra` | 6 IP (Dağıtık) | Train / Val (Grup) |
| 8 | `bruteforce_credential_stuffing` | `BRUTE_FORCE` | `python_custom` | 10 IP (Dağıtık) | Train / Val (Grup) |
| 9 | `bruteforce_password_spray` | `BRUTE_FORCE` | `python_custom` | 8 IP (Dağıtık) | **Hold-Out Test** |
| 10 | `scan_directory_ffuf` | `WEB_SCAN` | `ffuf` | 6 IP (Dağıtık) | Train / Val (Grup) |
| 11 | `scan_owasp_probes` | `WEB_SCAN` | `python_custom` | 10 IP (Dağıtık) | Train / Val (Grup) |
| 12 | `scan_sqli_sqlmap` | `WEB_SCAN` | `sqlmap` | 4 IP (Dağıtık) | **Hold-Out Test** |
| 13 | `c2_beaconing_exfil` | `C2_EXFIL` | `python_custom` | 14 IP (Dağıtık) | Train / Val (Grup) |
| 14 | `c2_stealth_exfil` | `C2_EXFIL` | `python_custom` | 8 IP (Dağıtık) | **Hold-Out Test** |

## 4.4. Log Toplama, Zemin Gerçeği Etiketleme ve Öznitelik Çıkarımı

Tam veri üretim boru hattı (`simulation/run_simulation.py`) altı aşamada çalışır: önce `validator.py` ile 14 YAML dosyası Pydantic şemasına göre doğrulanır; ardından `LogCollector` Nginx log dosyasını ve manifestoyu sıfırlar, senaryolar varsayılan tek tur yerine `--rounds 2` parametresiyle iki tam tur (senaryo başına `24s`) boyunca eşzamanlı normal trafikle koşturulur ve her koşum `ScenarioManifestRecord` olarak kaydedilir.

Dördüncü aşamada `GroundTruthLabeler` (`simulation/pipeline/labeler.py`), ham log satırlarını yalnızca zaman aralığına göre değil, **zaman penceresi + gerçek istemci IP'si** (`X-Forwarded-For` veya `remote_addr`) eşleşmesiyle etiketler. Saldırı senaryosu sırasında arka planda çalışan meşru IP'lerin ürettiği istekler `normal_background` senaryosu altında `NORMAL` olarak ayrılırken, zaman penceresi dışındaki 181 artık satır veri kirliliğini önlemek için dışlanmıştır. Böylece 35.177 ham JSON satırından 34.996 temiz etiketli log kaydı elde edilmiştir. Ham log izlerinden zemin gerçeği etiketlemesine, 24 boyutlu öznitelik çıkarımına, grup dengelemeye ve sızıntısız iki katmanlı bölmeye kadar uzanan uçtan uca veri boru hattı Şekil 4.2'de özetlenmektedir.

![Şekil 4.2. Log izinden 24 özniteliğe ve sızıntısız iki katmanlı grup bölmeye veri boru hattı](../sekiller/sekil_4_2_veri_pipeline_ve_bolme.png)

### 4.4.1. 24 Boyutlu Öznitelik Vektörü (`agents/ml/features.py`)

Hem `DatasetBuilder` hem de canlı `BehaviorTracker` aynı `extract_step_features()` fonksiyonunu çağırarak her 3 saniyelik adımda istemci başına dört ana kategoride toplanan 24 boyutlu bir öznitelik vektörü üretir: (1) Hız ve Zamanlama (indeks 0–5), (2) HTTP Durum ve Yöntem Dağılımı (6–13), (3) Yük, Gecikme ve Küresel Bağlam (14–18) ve (4) İstek Yükü İmza ve Entropi Skorları (19–23). Özellikle varyasyon katsayısı (`cv`, indeks 4) ve periyodiklik skoru (`beacon_score`, indeks 5), yalnızca son 3 saniyeye değil istemcinin son 24 saniyelik `rolling_timestamps` geçmişine bakılarak hesaplanır (`len(intervals) >= 4`, `cv < 0,15` ve ortalama aralık `0,2–10,0 s`). Bu birleştirme, `0,65–1,6 s` aralıklı C2 sinyallerinin (`c2_beaconing_exfil`: `0,65–1,15 s`; `c2_stealth_exfil`: `1,6 s`) 3 saniyelik pencerede sıfır çıkmasını engeller ve eğitim-canlı uyumsuzluğu riskini en aza indirir [12], [13].

$$CV = min(σ(Δt) / μ(Δt), 2,0)   |   beacon_score = max(0, 1 − CV)  (n_aralık ≥ 4, CV < 0,15, 0,2 ≤ μ(Δt) ≤ 10,0 s)$$

$$H(U) = − Σᵢ p(cᵢ) · log₂(p(cᵢ))   (İstek URI'sı Shannon Bilgi Entropisi)$$

URI karmaşıklığı Shannon bilgi entropisi `H(U)` [25] ile, SQLi/XSS/Traversal yükleri ise hem URL kod çözülmüş hem ham URI + POST gövdesi üzerinde düzenli ifade puanlamasıyla hesaplanır. Tablo 4.3'te 24 özniteliğin tam listesi verilmektedir.

Tablo 4.3. `extract_step_features` tarafından çıkarılan 24 boyutlu L7 öznitelik vektörü

| İndeks | Öznitelik Adı | Hesaplama ve Anlamı |
|---:|---|---|
| 0 | `req_rate` | İstemcinin 3 sn penceredeki saniye başına istek hızı (`n / duration`) |
| 1 | `peak_5s` | Kayan 5 saniyelik alt pencerede ulaşılan azami istek sayısı |
| 2 | `inter_arrival_mean` | Ardışık istekler arası ortalama zaman aralığı (saniye) |
| 3 | `inter_arrival_std` | İstekler arası zaman aralığının standart sapması |
| 4 | `cv` | Varyasyon katsayısı (`std / mean`, azami `2,0`), 24 sn kayan geçmişten |
| 5 | `beacon_score` | Periyodik C2 skoru (`1 - cv`, `4+` aralık ve `cv < 0,15` koşuluyla) |
| 6 | `post_ratio` | İstekler içindeki `POST` metodu oranı |
| 7 | `status_2xx_ratio` | HTTP `2xx` başarılı yanıt oranı |
| 8 | `status_401_ratio` | HTTP `401 Unauthorized` oranı (`BRUTE_FORCE` sinyali) |
| 9 | `status_408_ratio` | HTTP `408 Request Timeout` oranı (`Slowloris` soket tüketimi sinyali) |
| 10 | `status_404_ratio` | HTTP `404 Not Found` oranı (dizin ve keşif taraması sinyali) |
| 11 | `status_5xx_ratio` | HTTP `5xx` sunucu hatası oranı |
| 12 | `unique_paths_ratio` | Tekil temel yol sayısının toplam isteğe oranı |
| 13 | `unique_404_ratio` | `404` dönen tekil yolların toplam tekil yollara oranı |
| 14 | `avg_bytes_sent` | İstek başına ortalama yanıt boyutu (bayt) |
| 15 | `sens_hits_norm` | Hassas uç noktalara (`/orders/export`, `/.env`, `/.git` vb.) erişim sayısı (`min(hits/5, 1)`) |
| 16 | `avg_latency` | Ortalama istek işleme süresi (`request_time`, saniye) |
| 17 | `global_ip_share` | İstemcinin penceredeki toplam küresel trafik içindeki payı (`0,0–1,0`) |
| 18 | `unique_sources_norm` | Penceredeki küresel tekil IP sayısının normalize değeri (`min(ips/50, 1)`) |
| 19 | `uri_entropy_avg` | İstek URI'larının ortalama Shannon bilgi entropisi (`H`) [25] |
| 20 | `sqli_score_max` | URI ve POST gövdesindeki azami SQLi düzenli ifade imza skoru (`0,0–1,0`) |
| 21 | `xss_score_max` | URI ve POST gövdesindeki azami XSS düzenli ifade imza skoru (`0,0–1,0`) |
| 22 | `traversal_score_max` | URI ve POST gövdesindeki azami Path Traversal / LFI imza skoru (`0,0–1,0`) |
| 23 | `special_char_ratio_avg` | URI içindeki alfanümerik olmayan özel karakter oranının ortalaması |

### 4.4.2. Sekans Oluşturma, Grup Dengeleme ve Sızıntısız Bölme

`DatasetBuilder` (`simulation/pipeline/dataset_builder.py`), her `(client_ip, scenario, run_id)` varlığı için ardışık 3 saniyelik öznitelik vektörlerinden `SEQ_LEN = 8` uzunluğunda (`8 × 3s = 24s`) sekans tensörleri (`[N, 8, 24]`) oluşturur. Canlı sistemin oturumun başlangıcındaki erken adımları da sınıflandırabilmesi için `k = 2..8` arası erken ön-ek (*prefix*) dizileri `build_temporal_sequence()` fonksiyonunun kenar doldurma (*edge-padding*, ilk adım vektörünü geriye yayma) yöntemiyle üretilir; 8 adımdan uzun oturumlarda ise `stride = 1` ile kayan pencereler eklenir.

Arka plan trafiği nedeniyle ham dizilerde baskın olan `NORMAL` sınıfını (2.389 sekans) yapay sentetik örnek (*SMOTE* vb.) üretmeden dengelemek amacıyla `balance_by_group()` uygulanmıştır. Bu yöntem saldırı sınıflarının medyan sekans sayısının `1,35` katını üst sınır olarak belirler ve hiçbir `(scenario|run_id|ip)` grubunu bölmeden yalnızca tam grupları seçer. Böylece toplam ham 4.202 sekans, grup bütünlüğü korunarak **2.071** dengeli sekansa indirgenmiştir.

Ardından `DatasetSplitter` (`simulation/pipeline/splitter.py`) iki katmanlı **Katmanlı Grup Bölmesi** uygular [5]:
- **1. Katman (Hold-Out Araç ve Varyant İzolasyonu):** `dos_slowloris_slowhttptest`, `bruteforce_password_spray`, `scan_sqli_sqlmap` ve `c2_stealth_exfil` senaryolarının tüm sekansları eğitim ve doğrulamadan %100 izole edilerek doğrudan `test.npz` kümesine atanır.
- **2. Katman (Sınıf Bazlı Grup Bütünlüklü Bölme):** Kalan senaryolar `(scenario|run_id|ip)` grup kimliği bölünmeden tek parça hâlinde dağıtılır. Hold-Out test senaryosu bulunan dört saldırı sınıfında kalan eğitim/doğrulama senaryolarından test kümesine örnek aktarılmaz (`n_test = 0`) ve bu gruplar yaklaşık %85 `train.npz` / %15 `val.npz` olarak ayrılır; böylece saldırı sınıflarının test performansı %100 görülmemiş araç ve varyantlar üzerinde ölçülür. Hold-Out senaryosu bulunmayan `NORMAL` ve `FLASH_CROWD` sınıflarında ise gruplar %70 `train.npz` / %15 `val.npz` / %15 `test.npz` oranında bölünür. Kümeler arası `(scenario|run_id|ip)` grup kesişiminin boş küme olduğu (`zero_group_leakage = True`) çalışma zamanında `AssertionError` denetimiyle garanti altına alınır (aynı havuz IP adresi farklı bağımsız koşumlarda yeniden kullanılabilse de aynı oturumun örtüşen pencereleri asla kümeler arasına sızmaz).

Tablo 4.4 ve Şekil 4.3, derlenen nihai veri kümesinin alt küme ve sınıf dağılımını göstermektedir. Tablo 4.5 ise altı sınıfın çıkarılan tensörlerdeki fiziksel öznitelik ortalamalarını sunarak verinin alan gerçekçiliğini doğrulamaktadır.

Tablo 4.4. Sıfır grup sızıntılı nihai veri kümesinin alt küme ve sınıf dağılımı

| Küme | Sekans Sayısı | Oran (%) | Tekil Grup | `NORMAL` | `FLASH_CROWD` | `L7_DOS` | `BRUTE_FORCE` | `WEB_SCAN` | `C2_EXFIL` |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `train.npz` | 1.362 | %65,77 | 289 | 298 | 284 | 252 | 142 | 194 | 192 |
| `val.npz` | 262 | %12,65 | 58 | 61 | 68 | 44 | 19 | 38 | 32 |
| `test.npz` | 447 | %21,58 | 82 | 54 | 68 | 30 | 123 | 52 | 120 |
| **Toplam** | **2.071** | **%100,00** | **429** | **413** | **420** | **326** | **284** | **284** | **344** |

![Şekil 4.3. Sınıf ve alt küme bazında sekans dağılımı](../sekiller/sekil_4_3_veri_dagilimi.png)

Tablo 4.5. Sınıf bazlı gerçek öznitelik profili (son adım ortalamaları, `N = 2.071`)

| Sınıf | `req_rate` | `2xx` | `401` | `408` | `404` | `beacon_score` | `cv` | `avg_bytes_sent` | `avg_latency` | `global_ip_share` | `sqli` |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `NORMAL` | 0,56 | 0,956 | 0,014 | 0,000 | 0,030 | 0,002 | 0,459 | 845 B | 0,003 s | 0,052 | 0,000 |
| `FLASH_CROWD` | 1,69 | 0,971 | 0,001 | 0,000 | 0,028 | 0,000 | 0,945 | 798 B | 0,003 s | 0,030 | 0,000 |
| `L7_DOS` | 17,07 | 0,690 | 0,000 | 0,310 | 0,000 | 0,018 | 1,267 | 666 B | 1,551 s | 0,373 | 0,000 |
| `BRUTE_FORCE` | 2,51 | 0,000 | 1,000 | 0,000 | 0,000 | 0,184 | 0,229 | 196 B | 0,006 s | 0,080 | 0,000 |
| `WEB_SCAN` | 5,00 | 0,331 | 0,116 | 0,000 | 0,552 | 0,037 | 0,217 | 596 B | 0,006 s | 0,121 | 0,634 |
| `C2_EXFIL` | 0,92 | 1,000 | 0,000 | 0,000 | 0,000 | 0,906 | 0,016 | 13.079 B | 0,002 s | 0,054 | 0,000 |

*Not: Oran toplamlarındaki 0,001 düzeyindeki farklar üç ondalık basamağa yuvarlamadan ve ihmal edilebilir düzeydeki diğer durum kodlarından kaynaklanmaktadır.*
