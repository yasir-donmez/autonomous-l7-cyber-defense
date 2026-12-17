# 3. SİSTEM MİMARİSİ

Bu bölümde, tasarlanan otonom Katman 7 siber savunma sisteminin genel mimarisi, Docker Compose tabanlı konteyner topolojisi, Nginx Ağ Geçidi telemetri ve dinamik kural mekanizmaları, FastAPI mikroservisleri, savunma ajanı servis uç noktaları ve web tabanlı izleme paneli ayrıntılı olarak sunulmaktadır.

## 3.1. Genel Sistem Mimarisi ve Evrimi

Önerilen sistem, dış istemcilerden gelen tüm HTTP trafiğini tek bir ters vekil (*reverse proxy*) noktasında toplayan, erişim günlüklerini üç saniyelik döngülerle analiz eden ve onaylanan savunma kararlarını yine aynı Katman 7 ağ geçidi üzerinde icra eden kapalı döngü bir mikroservis mimarisi olarak kurgulanmıştır [4], [9]. Sistemin genel bileşen yapısı ve veri akışı Şekil 3.1'de gösterilmektedir.

![Şekil 3.1. Otonom L7 siber savunma ve mikroservis sistem mimarisi](../sekiller/sekil_3_1_sistem_mimarisi.png)

Projenin ilk tasarım aşamasında teşhis ve denetim katmanları için yerel Büyük Dil Modeli (*Large Language Model*, LLM) tabanlı ReAct akıl yürütme yaklaşımı denenmiş, ancak çıkarım gecikmesinin üç saniyelik gerçek zamanlı pencere bütçesini aşması ve yapılandırılmış JSON çıktılarında zaman zaman kararsızlık oluşması nedeniyle bu yaklaşımdan vazgeçilmiştir. Mevcut nihai mimaride karar mekanizması tamamen düşük gecikmeli `CyberHybridNet` derin öğrenme modeline ve deterministik kural kalkanına taşınmış; ayrıca erken prototipte yer alan yedek ödeme servisi, yük devretme (*failover*) ve konteyner düzeyinde ağdan koparma/yeniden başlatma (`isolate` / `restart_service`) eylemleri sadeleştirilerek çevre savunması odaklı çekirdek L7 Ağ Geçidi müdahale döngüsüne (HTTP 403 engelleme ve HTTP 429 hız sınırlama) odaklanılmıştır. Arka uç servislerinin erişilebilirliği ise `/health` kontrolleriyle sürekli izlenmeye devam etmektedir.

## 3.2. Docker Compose Konteyner Topolojisi

Tüm sistem bileşenleri, `docker-compose.yml` dosyası aracılığıyla `app-net` adlı izole bir Docker köprü (*bridge*) ağı üzerinde altı bağımsız konteyner olarak orkestre edilmektedir [9]. Yalnızca dış erişime açık `nginx-gateway` (80 portu) ve izleme arayüzüne veri sağlayan `defense-agent` (8000 portu) konak makine portlarına bağlanmıştır; arka uç mikroservisleri (`auth-service`, `order-service`, `payment-service`) konak makineye doğrudan port açmamakta ve yalnızca `app-net` iç ağı üzerinden (dış istemciler açısından ise `nginx-gateway` `/auth/`, `/orders/` ve `/payment/` yönlendirmeleri aracılığıyla) erişilebilir durumdadır. Bu izolasyon, istemcilerin ağ geçidini atlayarak doğrudan iç servislere ulaşmasını engellemektedir. Ağ ve konteyner topolojisinin görsel yerleşimi Şekil 3.2'de sunulmaktadır.

![Şekil 3.2. Docker app-net ağ ve konteyner topolojisi](../sekiller/sekil_3_2_ag_topolojisi.png)

Ortak veri paylaşımı iki temel birim (*volume*) üzerinden yürütülmektedir: `nginx_logs` birimi ağ geçidinin ürettiği `access.json.log` dosyasını hem `defense-agent` hem de `cyber-simulation` konteynerleriyle paylaşırken, `./gateway/conf.d` bağlama noktası savunma ajanının dinamik engelleme ve hız sınırlama kurallarını doğrudan ağ geçidi yapılandırmasına yazabilmesini sağlamaktadır. Ayrıca `defense-agent` konteyneri, Docker soketi (`/var/run/docker.sock`) aracılığıyla ağ geçidini sıfır kesintiyle yeniden yükleme (`nginx -s reload`), `check_allowlist` için dahili konteyner IP adreslerini çözümleme ve kontrol paneli üzerinden `cyber-simulation` senaryolarını tetikleme yetkisine sahiptir. Tablo 3.1'de altyapıyı oluşturan altı konteynerin görevleri özetlenmektedir.

Tablo 3.1. Docker Compose (`app-net`) konteyner topolojisi ve bileşen rolleri

| Konteyner Adı | Görüntü / Teknoloji | Ağ ve Port | Temel Görev |
|---|---|---|---|
| `nginx-gateway` | Nginx (L7 Reverse Proxy) | `app-net`, konak `:80` | Tüm HTTP trafiğini yönlendirme, JSON loglama, dinamik `blocklist.conf` / `ratelimit.conf` uygulama |
| `auth-service` | Python / FastAPI | `app-net`, iç `:8000` | Tuzlanmış SHA-256 parola doğrulama ve HS256 JWT jetonu üretme/doğrulama |
| `order-service` | Python / FastAPI | `app-net`, iç `:8000` | Sipariş listeleme (`/orders`), toplu veri dökümü (`/orders/export`) ve ödeme çağrısı |
| `payment-service` | Python / FastAPI | `app-net`, iç `:8000` | Sipariş servisinden gelen ödeme isteklerini (`/pay`) işleme |
| `defense-agent` | Python / FastAPI + PyTorch | `app-net`, konak `:8000` | 3 sn döngülü gözlem, CyberHybridNet batch çıkarımı, guardrail denetimi, icra ve panel API |
| `cyber-simulation` | Python + `k6`, `hydra`, `ffuf`, `sqlmap`, `slowhttptest` | `app-net` | Arka plan Poisson normal trafiği ve 14 senaryolu hibrit trafik üretimi (12 saldırı, 1 izdiham, 1 normal) |

## 3.3. Nginx L7 Ağ Geçidi Yapılandırması

`gateway/nginx.conf` yapılandırması, hem gözlemci ajanın ihtiyaç duyduğu ayrıntılı telemetriyi kesintisiz üretecek hem de icra motorunun yazdığı kuralları sıfır kesintiyle devreye alacak şekilde tasarlanmıştır.

### 3.3.1. JSON Erişim Logu Biçimi ve Gerçek İstemci Kimliği

Nginx, tamponlama yapmadan doğrudan `/var/log/nginx/access.json.log` dosyasına `json_analytics` biçiminde kayıt yazmaktadır. Simülasyon konteynerinin tek bir Docker konteyneri içinden birden fazla sanal istemci IP'sini (`198.51.100.x`, `203.0.113.x`, `192.0.2.x`, `172.28.0.x`) temsil edebilmesi ve bu IP'lerin `deny <IP>;` kurallarıyla doğrudan eşleşebilmesi için `set_real_ip_from 172.16.0.0/12` ve `real_ip_header X-Forwarded-For` yönergeleri tanımlanmıştır. Böylece `ObserverAgent` tarafından okunan istemci IP adresi ile Nginx'in `$remote_addr` değişkeninde engelleme uyguladığı IP adresi birebir örtüşmektedir. (Üretim ortamında `set_real_ip_from` yönergesinin yalnızca güvenilir yük dengeleyici adresleriyle sınırlandırılacağı yapılandırma yorumunda ayrıca belirtilmiştir.)

Slowloris gibi düşük bant genişlikli soket tüketim saldırılarının yakalanabilmesi amacıyla `client_header_timeout 5s` ve `client_body_timeout 5s` zaman aşımları ile `client_max_body_size 64k` sınırı tanımlanmıştır. Başlıklarını 5 saniye içinde tamamlamayan bağlantılar Nginx tarafından `408 Request Timeout` koduyla sonlandırılmakta ve `request_time` değeriyle birlikte erişim loguna düşmektedir. Tablo 3.2'de `json_analytics` log satırındaki 13 alan açıklanmaktadır.

Tablo 3.2. Nginx `access.json.log` JSON erişim logu alanları

| Alan Adı | Nginx Değişkeni | Veri Tipi / Açıklama |
|---|---|---|
| `msec` | `$msec` | Milisaniye duyarlıklı Unix zaman damgası (zaman aralığı ve CV hesabı için) |
| `time_local` | `$time_iso8601` | ISO-8601 biçimli yerel zaman damgası |
| `remote_addr` | `$remote_addr` | `real_ip_header` sonrası çözümlenmiş istemci IP adresi |
| `x_forwarded_for` | `$http_x_forwarded_for` | İstemcinin gönderdiği `X-Forwarded-For` başlık değeri |
| `request_method` | `$request_method` | HTTP metodu (`GET`, `POST` vb.) |
| `request_uri` | `$request_uri` | Sorgu dizgesi dahil tam istek yolu |
| `status` | `$status` | HTTP yanıt durum kodu (`200`, `401`, `403`, `404`, `408`, `429`, `503` vb.) |
| `body_bytes_sent` | `$body_bytes_sent` | Gönderilen yanıt gövdesi boyutu (bayt) |
| `bytes_sent` | `$bytes_sent` | Başlıklar dahil toplam yanıt boyutu (bayt) |
| `request_time` | `$request_time` | İsteğin toplam işlenme süresi (saniye) |
| `upstream_response_time` | `$upstream_response_time` | Arka uç servis yanıt süresi (saniye) |
| `http_user_agent` | `$http_user_agent` | İstemci `User-Agent` dizesi |
| `request_body` | `$request_body` | `POST` gövdesi içeriği (body SQLi/XSS tespiti için) |

### 3.3.2. Dinamik Engelleme ve Hız Sınırlama Mekanizması

Ağ geçidi iki dinamik yapılandırma dosyasını çalışma zamanında dahil etmektedir:
- **`/etc/nginx/conf.d/blocklist.conf`:** `server` bloğu içinde `include` edilir. `Executor` tarafından eklenen `deny <IP>;` satırları, ilgili IP'den gelen tüm sonraki istekleri anında HTTP `403 Forbidden` ile reddeder.
- **`/etc/nginx/conf.d/ratelimit.conf`:** `map $remote_addr $rate_limited_ip` bloğu içinde okunur. Savunma ajanı orta güven aralığında (`0,65 ≤ güven < 0,82`) bir IP için `<IP> 1;` satırını yazdığında `$rate_limited_ip` boş olmayan bir anahtar üretir ve `limit_req_zone $rate_limited_ip zone=strict_rate_limit:10m rate=2r/s`, `limit_req zone=strict_rate_limit burst=3 nodelay` ile birlikte `limit_req_status 429;` yönergesi devreye girer. Böylece eşiği aşan istemcilere varsayılan `503` yerine anlamsal olarak doğru HTTP `429 Too Many Requests` yanıtı döndürülür. Listede yer almayan meşru IP'ler için `$rate_limited_ip` boş string (`""`) kaldığından Nginx `limit_req` bu istemcilere hiçbir hız kısıtı uygulamaz.

Kural dosyalarında yapılan her değişikliğin ardından `Executor`, Docker istemcisi üzerinden `nginx -s reload` komutunu çalıştırarak açık meşru bağlantıları düşürmeden yapılandırmayı canlı olarak yeniler.

## 3.4. Arka Uç Mikroservisleri

Ağ geçidinin arkasında üç adet FastAPI tabanlı mikroservis çalışmaktadır:
- **`auth-service` (`services/auth_service/main.py`):** Demo kullanıcıların (`admin`, `user1`, `yasir`) parolalarını `SALT` değerine bağlı tuzlanmış SHA-256 özeti olarak saklar. `/login` uç noktası hem `application/json` hem de `THC-Hydra` gibi araçların kullandığı `application/x-www-form-urlencoded` gövde biçimlerini destekler. Başarılı girişte HS256 algoritmalı ve 60 dakika geçerlilik süreli gerçek bir JWT jetonu döndürür; hatalı kimlik bilgisinde ise brute-force tespiti için kritik sinyal olan `401 Unauthorized` yanıtı üretir. `/verify` uç noktası jeton imzasını ve süresini doğrular.
- **`order-service` (`services/order_service/main.py`):** `GET /orders` ile son beş siparişi (~1 KB) döndürür. `POST /orders` uç noktası gelen siparişi işlemek üzere iç ağ üzerinden `http://payment-service:8000/pay` adresine HTTP isteği gönderir; ödeme servisi erişilemez olduğunda `503 Service Unavailable`, ödeme reddedildiğinde `502 Bad Gateway` döner. `GET /orders/export` uç noktası ise 150 sentetik sipariş kaydından oluşan büyük boyutlu (~35–45 KB) bir JSON dökümü döndürerek veri sızdırma (*C2_EXFIL*) senaryolarında gerçekçi `bytes_sent` farkı oluşturur.
- **`payment-service` (`services/payment_service/main.py`):** Sipariş servisinden gelen ödeme taleplerini `/pay` uç noktasında karşılar ve `/health` üzerinden sağlık durumunu bildirir.

## 3.5. Savunma Ajanı Döngüsü ve MAPE-K Eşlemesi

`defense-agent` servisi (`agents/main.py`), `lifespan` yaşam döngüsü bağlam yöneticisi içinde başlatılan `continuous_defense_worker()` arka plan göreviyle her `WINDOW_SIZE_SECONDS = 3` saniyede bir tam otonom kontrol döngüsü yürütür. Döngünün her adımında önce mikroservis sağlık kontrolleri (`check_health`) ve süresi dolmuş karantina/hız sınırı kayıtlarının temizlenmesi (`process_quarantines`) gerçekleştirilir; ardından `observer.step()` ile yeni Nginx logları okunup `run_pipeline_cycle()` çalıştırılır. Döngü sonunda geçen süre hesaplanarak `max(0, 3,0 - elapsed)` kadar uyunur; böylece zaman kayması (*drift*) olmadan kararlı 3 saniyelik örnekleme ritmi korunur.

Ayrıca `defense-agent` açılışında `executor.sync_quarantines_from_blocklist()` çağrısı yürütülerek servisin yeniden başlatılması durumunda `blocklist.conf` ve `ratelimit.conf` dosyalarında hâlihazırda kayıtlı olan engelleme ve hız sınırı kuralları bellekteki `active_quarantines` ve `active_rate_limits` tablolarıyla yeniden senkronize edilir. Bu kalıcılık mekanizması, ajanın yeniden başlatılması hâlinde önceden engellenmiş saldırgan IP'lerin TTL takibinin kaybolmasını önlemektedir.

Bu mimari, Kephart ve Chess tarafından tanımlanan MAPE-K öz-uyarlamalı kontrol döngüsüyle [4] birebir örtüşmektedir. Tablo 3.3, yazılım modüllerinin MAPE-K bileşenleriyle eşlemesini göstermektedir.

Tablo 3.3. Savunma ajanı modüllerinin MAPE-K referans modeli ile eşlemesi

| MAPE-K Bileşeni | Sistem Modülü | Temel Sorumluluk |
|---|---|---|
| **Monitor** (İzleme) | `ObserverAgent`, `BehaviorTracker` | 3 sn log okuma, 24 sn kayan zaman tamponu, aktif IP başına 24 öznitelik çıkarımı |
| **Analyze** (Analiz) | `DiagnosticianAgent`, `CyberHybridNet` | Allowlist dışı tüm IP'lerin `[K, 8, 24]` batch çıkarımı, tehdit önceliklendirmesi ve XAI kanıtı |
| **Plan** (Planlama) | `VerifierAgent`, `ResponderAgent` | Kırmızı çizgi allowlist vetosu, 0,65 / 0,82 güven kapısı ve TTL=30 sn müdahale planı (`block_at_gateway`, `rate_limit`, `observe`) |
| **Execute** (İcra) | `Executor` | `blocklist.conf` (HTTP 403), `ratelimit.conf` (HTTP 429), `nginx -s reload` ve arka uç `/health` denetimi |
| **Knowledge** (Bilgi) | `SystemState` | Pencere geçmişi, ham istek tamponu, döngü kayıtları, karantina/hız sınırı TTL'leri ve servis sağlık durumu (`service_health`) |

### 3.5.1. Bileşenler Arası Veri Sözleşmeleri (Pydantic Modelleri)

Savunma boru hattındaki tüm katmanlar arası veri alışverişi, `agents/models.py` içinde tanımlanan katı tip denetimli Pydantic şemaları üzerinden yürütülmektedir. Bu sözleşmeler sayesinde hem ajan modülleri arasındaki arayüz uyumu korunmakta hem de kontrol paneline sunulan JSON yanıtları standartlaştırılmaktadır:

- **`IPStats` ve `WindowStats`:** Gözlemci ajanın üç saniyelik pencere sonunda ürettiği özet telemetriyi taşır. `WindowStats` toplam istek, anlık RPS, tekil IP sayısı, hata oranı, yetki hatası oranı ve en yoğun 15 istemcinin `IPStats` kayıtlarını (beaconing skoru, ham CV, pencere `401`/`404` sayıları, 5 sn azami istek, hassas uç nokta temasları) içerir.
- **`IndictmentReport`:** `CyberHybridNet` tarafından üretilen teşhis çıktısıdır. Tehdit durumu (`is_threat`), sınıf adı (`threat_type`), güven skoru, hedef IP, aday eylem, altı sınıflı olasılık dağılımı (`class_probabilities`), sekiz adımlı dikkat ağırlıkları (`attention_weights`), tepe dikkat adımı (`attention_peak_step`), anahtar öznitelik özeti ve çıkarım gecikmesini (`inference_latency_ms`) barındırır.
- **`VerificationReport` ve `ActionProposal`:** `VerifierAgent` denetim sonucunu (`APPROVED`, `DOWNGRADED`, `VETOED`, `ERROR`), onaylanan eylemi, TTL süresini ve kırmızı çizgi tetiklenme bayrağını (`is_red_line_rejection`) içerir. Yalnızca `approved_by_guardrails=True` olan `ActionProposal` nesneleri `Executor` tarafından işlenir.
- **`CycleRecord` ve `AgentStepDetail`:** Her üç saniyelik döngünün Gözlem, DL Analist, Güvenlik Denetçisi ve Uygulayıcı adımlarındaki sürelerini (`duration_ms`), özetlerini ve gerekçelerini tek bir adli kayıt altında birleştirir.

`defense-agent` servisi aynı zamanda kontrol paneli ve otomatik demo yönetimi için dokuz REST API yönlendirmesi sunmaktadır: `/health`, `/api/dashboard/stats`, `/api/dashboard/cycles`, `/api/dashboard/scratchpad`, `/api/dashboard/events`, `/api/dashboard/topology`, `/api/dashboard/model-report`, `/api/simulation/attack` ve `/api/simulation/reset` (ayrıca `/api/dashboard/reset` takma adıyla). Bu uç noktaların ayrıntılı listesi Ek- 3'te verilmiştir.

## 3.6. Next.js Kontrol Paneli

İnsan operatörün otonom sistemin kararlarını şeffaf biçimde izleyebilmesi amacıyla `dashboard/` dizininde Next.js 14.2, Tailwind CSS ve Lucide simge kütüphaneleriyle geliştirilmiş bir web kontrol paneli yer almaktadır. Panel, `defense-agent` REST API'sini periyodik olarak sorgulayarak dört ana görünüm sunmaktadır:

1. **Komuta Merkezi (`OverviewTab`):** Anlık trafik hızı (`req/s`), aktif tekil istemci sayısı, aktif ağ geçidi engelleme (HTTP 403) ve hız sınırı (HTTP 429) kuralları, trafik zaman serisi grafiği (`TrafficChart`), son tehdit olayları ve doğrudan panel üzerinden tek tıkla 24 saniyelik simülasyon senaryosu tetikleme denetimlerini içerir.
2. **XAI ve Model Analizi (`XaiModelTab`):** Canlı döngüdeki veya son tehdit döngüsündeki özet tanı etiketlerini (sınıf, güven, tepe dikkat adımı, hedef IP, adli kanıt), altı sınıflı softmax olasılık dağılımını, 8 zaman adımındaki Additive Temporal Attention ağırlıklarını, seçilen 12 temel L7 özniteliğini ve `VerifierAgent` güvenlik kalkanı kararlarını görselleştirir.
3. **Adli Kayıtlar (`ForensicsTab`):** İşlenen tüm 3 saniyelik döngüleri (`CycleRecord`), "Tümü", "Sadece Tehditler" ve "Kırmızı Çizgi / Veto" filtreleriyle listeler; her satır açıldığında Gözlem, DL Analist, Güvenlik Denetçisi ve Uygulayıcı adımlarının milisaniye sürelerini ve gerekçelerini gösterir.
4. **Ağ Topolojisi (`TopologyFlow`):** `app-net` ağındaki üç arka uç mikroservisinin (`auth-service`, `order-service`, `payment-service`) aktif `/health` yoklama sonuçlarını, diğer üç bileşenin (`ağ-geçidi (gateway)`, `defense-agent`, `cyber-simulation`) bağlantı/çalışma durumu göstergelerini, aktif engelleme/hız sınırı sayılarını ve kırmızı çizgi veto günlüklerini şematik olarak sunar.

Sekiz farklı kaynak IP adresi (`203.0.113.20–27`) ile eşzamanlı yürütülen canlı bir `ddos_http_flood_k6` saldırısı sırasında kontrol panelinin dört sekmesinden alınan gerçek çalışma görüntüleri Şekil 3.3, Şekil 3.4, Şekil 3.5 ve Şekil 3.6'da sunulmaktadır. Şekil 3.3'te görüldüğü üzere çok kaynaklı bir saldırıda `DiagnosticianAgent` penceredeki sekiz saldırgan IP'nin tamamını tek `[K, 8, 24]` yığın çıkarımında yakalayıp tamamına eşzamanlı `HTTP 403` engeli uygulamaktadır. Buna karşılık Şekil 3.4'teki `XAI & Model` sekmesi, birden fazla istemcinin dikkat ağırlıklarını yapay olarak ortalama almak yerine her zaman öncelik sıralamasında (`threats.sort`, eşitlik hâlinde model güven skoruna göre) en üst sıradaki birincil hedefin (`threats[0]`, örnekte `203.0.113.24`) özgün tensör açıklamasını çizdirir ve eşzamanlı tespit edilen diğer saldırganları `+7 ek tehdit` etiketiyle raporlar. Şekil 3.5 ve Şekil 3.6 ise aynı `#323` döngüsünün milisaniye bazlı dört ajanlı adli dökümünü ve altı konteynerli canlı ağ topolojisini belgelemektedir.

![Şekil 3.3. Kontrol paneli Komuta Merkezi görünümü ve çoklu IP engelleme tablosu](../sekiller/sekil_3_3_panel_komuta_merkezi.png)

![Şekil 3.4. Kontrol paneli XAI ve Model sekmesi canlı karar açıklaması görünümü](../sekiller/sekil_3_4_panel_xai_model.png)

![Şekil 3.5. Kontrol paneli Adli Kayıtlar sekmesi ve döngü adımları detayı](../sekiller/sekil_3_5_panel_adli_kayitlar.png)

![Şekil 3.6. Kontrol paneli Mikroservis Ağ Topolojisi ve aktif koruma görünümü](../sekiller/sekil_3_6_panel_ag_topolojisi.png)
