# OTONOM SİBER SAVUNMA VE SİSTEM İYİLEŞTİRME PROJESİ
## Detaylı Sistem Mimarisi, Servisler ve Normal Trafik Kılavuzu (V2)

> **Not:** Bu belge, hiçbir harici dokümantasyona (`.md`, `doc/` vb.) itibar edilmeden, doğrudan projenin **çalışan kaynak kodları** (`docker-compose.yml`, `nginx.conf`, Python servisleri ve `locustfile.py`) satır satır analiz edilerek sıfırdan hazırlanmıştır.

---

## 1. BÖLÜM: BÜYÜK RESİM (Kuşbakışı Bakış)

### Projenin Temel Amacı
Bu proje; dışarıdan gelen meşru müşteri trafiği ile siber saldırıları birbirinden ayırt edebilen, siber saldırı anında kötü niyetli kaynakları dinamik olarak engelleyen ve servis arızalarında (örneğin kasanın çökmesi durumunda) insan müdahalesine gerek kalmadan **kendi kendini iyileştiren (self-healing)** otonom bir mikroservis mimarisidir.

### Sistemin Katmanları
Sistem 4 temel blok üzerine inşa edilmiştir:
1. **Giriş ve Yönlendirme (Nginx Gateway):** Sistemin dış dünyaya açık tek kapısı.
2. **Uygulama Mikroservisleri:**
   * Kimlik Servisi (`auth-service`)
   * Sipariş Servisi (`order-service`)
   * Ana Ödeme Servisi (`payment-service`) ve Yedek Kasa (`payment-backup`)
3. **Normal Trafik Simülatörü (`locust-traffic`):** Sistemi gerçek bir e-ticaret mağazası gibi canlı tutan sanal müşteri motoru.
4. **Otonom Savunma Sistemi (`defense-agent`):** Arka planda logları ve sistem sağlığını izleyen yapay zekalı koruma kalkanı.

---

## 2. BÖLÜM: AĞ TOPOLOJİSİ VE PORT İZOLASYONU

Sistemin konteyner mimarisi `docker-compose.yml` dosyasından incelendiğinde çok kritik bir güvenlik tasarımı görülmektedir:

```
[ İnternet / Dış Dünya ]
           │
           │ Sadece Port 80 Açık
           ▼
  ┌─────────────────┐
  │  nginx-gateway  │ (Port: 80:80)
  └────────┬────────┘
           │
   [ Özel Dahili Ağ: "app-net" (Bridge) ]
           │
           ├───► [auth-service]    (Port: 8000 - Dışa KAPALI)
           ├───► [order-service]   (Port: 8000 - Dışa KAPALI)
           ├───► [payment-service] (Port: 8000 - Dışa KAPALI)
           └───► [payment-backup]  (Port: 8000 - Dışa KAPALI)
```

### Kritik Güvenlik Detayları:
1. **Tek Giriş Kapısı (Port 80):** 
   Dış dünyaya yalnızca `gateway` konteynerinin 80 numaralı portu açılmıştır (`ports: - "80:80"`).
2. **Dışarıya Kapalı Mikroservisler:** 
   `auth-service`, `order-service` ve `payment-service` bloklarında **hiçbir `ports` tanımı yoktur**. Bu servisler sadece Docker'ın kendi oluşturduğu özel `app-net` köprü ağı içinde yaşarlar.
3. **Baypas Edilemez Güvenlik:** 
   Dışarıdaki hiçbir kullanıcı veya saldırgan, Nginx kapısını atlatıp doğrudan ödeme veya sipariş servisine istek atamaz. Bütün trafik Nginx'in kontrolünden geçmek zorundadır.

---

## 3. BÖLÜM: AĞ GEÇİDİ (NGINX GATEWAY)
*Kaynak Kod: `gateway/nginx.conf`*

Nginx, sisteme gelen istekleri karşılayan ve ilgili mikroservise dağıtan **Ters Vekil Sunucudur (Reverse Proxy)**.

### Kodun İçindeki Hayati Mekanizmalar:
1. **Analitik Loglama Formatı (`json_analytics`):**
   * Nginx, her gelen isteği standart karmaşık metin yerine **JSON formatında** `/var/log/nginx/access.json.log` dosyasına yazar.
   * Loglanan alanlar: `msec` (milisaniye zaman damgası), `remote_addr` (istek atan IP), `x_forwarded_for` (varsa yönlendirilen IP), `request_method` (GET, POST), `request_uri` (gidilen sayfa), `status` (yanıt kodu 200, 401, 403 vb.), `request_time` (yanıt süresi) ve `http_user_agent` (tarayıcı kimliği).
2. **Dinamik Engelleyici (`include /etc/nginx/conf.d/blocklist.conf;`):**
   * Nginx yapılandırmasının 65. satırında yer alır.
   * Savunma ajanı kötü niyetli bir IP adresi tespit ettiğinde bu dosyaya `deny <IP>;` kuralı yazar ve Nginx'e hafif bir sinyal (`reload`) gönderir. Nginx anında o IP'den gelen tüm istekleri içeri almadan `HTTP 403 Forbidden` ile geri püskürtür.
3. **Dinamik Hız Sınırlama (`ratelimit.conf`):**
   * Kodun 40. ve 68. satırlarında tanımlıdır (`rate=2r/s burst=3 nodelay`).
   * Şüpheli görülen IP'ler tamamen engellenmek yerine bu listeye eklenerek saniyede en fazla 2 istek atabilecek şekilde yavaşlatılabilir.
4. **IP Sahteciliği Kalkanı (`set_real_ip_from`):**
   * Kodun 61-62. satırlarında:
     ```nginx
     set_real_ip_from 172.16.0.0/12;
     real_ip_header X-Forwarded-For;
     ```
   * Nginx, sadece Docker'ın iç ağından gelen `X-Forwarded-For` başlıklarını dikkate alır. Dışarıdan yabancı birinin kafasına göre uydurduğu sahte IP başlıklarını çöpe atar ve gerçek ağ IP'sini baz alır.
5. **Yönlendirme Kuralları (Routing):**
   * `/health` ➔ Gateway kendi sağlık durumunu döner (`HTTP 200`).
   * `/auth/` ➔ `http://auth-service:8000` adresine yönlendirir.
   * `/orders/` ve `/orders` ➔ `http://order-service:8000` adresine yönlendirir.
   * `/payment/` ➔ `http://payment-service:8000` adresine yönlendirir.

---

## 4. BÖLÜM: KİMLİK DOĞRULAMA SERVİSİ (AUTH SERVICE)
*Kaynak Kod: `services/auth_service/main.py`*

Kullanıcıların sisteme giriş yaptığı, şifrelerin doğrulandığı ve dijital oturum biletlerinin (JWT) dağıtıldığı FastAPI servisidir.

### Kodun Çalışma Detayları:
1. **Şifre Güvenliği (Tuzlama ve SHA-256 Hash):**
   * Şifreler sistemde asla düz metin olarak tutulmaz.
   * `hash_password(password)` fonksiyonu:
     ```python
     hashlib.sha256(f"{SALT}{password}".encode("utf-8")).hexdigest()
     ```
   * Şifrenin başına `SALT` ("defense_auth_salt_2026") kelimesi eklenir ve SHA-256 algoritmasından geçirilir. Böylece veritabanı çalınsa bile şifreler geri çözülemez.
   * Tanımlı Geçerli Kullanıcılar:
     * `admin`: `secret123`
     * `user1`: `pass456`
     * `yasir`: `project2026`
2. **Dijital Kimlik Kartı (JWT Token Üretimi):**
   * Kullanıcı adı ve şifre doğru girildiğinde `create_jwt_token(username)` çalışır.
   * Token içine `sub` (kullanıcı adı), `iat` (üretilme zamanı) ve `exp` (son geçerlilik zamanı: varsayılan 60 dakika) bilgileri yazılır ve gizli `JWT_SECRET` anahtarı ile dijital olarak imzalanır.
3. **Uç Noktalar (Endpoints):**
   * `GET /health`: Servis ayakta mı kontrolü (`HTTP 200`).
   * `POST /login`: Giriş kontrolü. Bilgiler doğruysa `status="success"` ve `token` döner. Şifre yanlışsa **`HTTP 401 Unauthorized`** fırlatır. Savunma ajanı loglarda peş peşe 401 gördüğünde şifre deneme saldırısını anlar.
   * `GET /verify`: Kendisine sunulan token'ın imzasını ve süresini doğrular. Süresi dolmuşsa `HTTP 403 Forbidden` döner.

---

## 5. BÖLÜM: SİPARİŞ SERVİSİ (ORDER SERVICE)
*Kaynak Kod: `services/order_service/main.py`*

Müşterilerin sepetlerini oluşturduğu ve sipariş verdiği FastAPI servisidir.

### Kodun Çalışma Detayları:
1. **Geçici Hafıza (In-Memory Veritabanı):**
   * Siparişler harici bir veritabanı yerine `orders_db = []` isimli Python listesinde saklanır.
   * `GET /orders` çağrıldığında hafızadaki son 50 sipariş listelenir (`orders_db[-50:]`).
   * Sistem yeniden başladığında bu liste sıfırlanır.
2. **Ödeme Entegrasyonu ve Kilitlenme Koruması (Timeout):**
   * Müşteri `POST /orders` ile sipariş oluşturduğunda, sipariş servisinin bu satışı onaylaması için Ödeme Servisi'ne gidip parayı tahsil etmesi gerekir.
   * Kodun 94. satırında hayati bir güvenlik önlemi vardır:
     ```python
     with httpx.Client(timeout=3.0) as client:
         resp = client.post(f"{target_payment_url}/pay", json={...})
     ```
   * **3 Saniye Kuralı:** Eğer ödeme servisi çökmüşse veya aşırı yavaşlamışsa, sipariş servisi sonsuza kadar beklemez! 3 saniye dolduğu anda bağlantıyı keser ve `HTTP 503 Service Unavailable` döner. Böylece sipariş servisi kilitlenmekten korunur.
3. **Otonom İyileştirme Düğmesi (`/admin/payment-target`):**
   * Kodun 129. satırında yer alır.
   * Normal şartlarda siparişler `PRIMARY_PAYMENT_URL` (ana ödeme servisi) üzerinden tahsil edilir.
   * Ancak ana kasa çöktüğünde savunma ajanı bu uç noktaya `target="backup"` parametresiyle bir istek gönderir. Servis anında yönünü `BACKUP_PAYMENT_URL` (yedek kasa) olarak günceller ve bunu `/config/payment_target.json` paylaşılan dosyasına yazar. Sipariş akışı hiç kesilmeden devam eder.
4. **Veri Sızdırma Simülasyon Noktası (`GET /orders/export`):**
   * İçerideki bir casus yazılımın dışarı veri kaçırma davranışını test etmek için yazılmıştır. Çağrıldığında 150 adet sentetik sipariş kaydı dökümü (~35KB - 45KB boyutunda) döner.

---

## 6. BÖLÜM: ÖDEME SERVİSLERİ (PAYMENT SERVICE & BACKUP)
*Kaynak Kod: `services/payment_service/main.py`*

Paranın tahsil edildiği kasa servisidir. Sistemde iki adet ödeme konteyneri çalışır:
* `payment-service`: Ana kasa (`IS_BACKUP=false`).
* `payment-backup`: Yedek kasa (`IS_BACKUP=true`).

İkisi de birebir aynı Python kodunu çalıştırır ancak çevre değişkenleriyle rolleri ayrılmıştır.

### Kodun Çalışma Detayları:
1. **Ödeme Alma (`POST /pay`):**
   * Gelen sipariş numarası ve tutarını alır, benzersiz bir `payment_id` (`pay-173...`) üretir, işlemi yapan servisin adını ve yedek kasa olup olmadığını yanıtta belirtir.
2. **Kaos ve Arıza Enjeksiyon Mekanizması (`chaos_state`):**
   * Sistemin kendi kendini iyileştirme yeteneğini test etmek için kodun içine özel "arıza düğmeleri" yerleştirilmiştir:
     * `POST /chaos/fail?enable=true`: Ödeme servisini kasten bozar. Servis bundan sonra her sağlık kontrolüne ve ödeme isteğine **`HTTP 500 Internal Server Error`** yanıtı verir.
     * `POST /chaos/latency?seconds=5.0`: Servise yapay bir gecikme ekler (`time.sleep(5.0)`). Sipariş servisi 3 saniyede pes ettiği için sistem ödeme servisinin tıkandığını anlar.
     * `POST /chaos/fail?enable=false`: Arızayı sonlandırıp servisi normale döndürür.

---

## 7. BÖLÜM: NORMAL TRAFİK SİMÜLASYONU (LOCUST)
*Kaynak Kod: `simulation/locustfile.py` ve `docker-compose.yml`*

Sistemin zemininde sürekli çalışan ve gerçek insan davranışlarını taklit eden yapay müşteri motorudur.

### Çalışma Parametreleri:
`docker-compose.yml` dosyasındaki komut:
```bash
locust -f locustfile.py --host=http://gateway --headless -u 5 -r 1
```
* **`-u 5`:** Sistemde eş zamanlı olarak **tam 5 sanal müşteri** dolaşır.
* **`-r 1`:** Sisteme saniyede 1 kullanıcı dahil edilir (5 saniyede 5 kişiye ulaşılır).
* Bu 5 sanal kullanıcı sistem kapatılana kadar sitede kalır; sonsuz bir döngüde gezinmeye devam eder.

### Gerçekçilik Öğeleri:
1. **IP Havuzu:** 30 adet masum IP tanımlanmıştır (`198.51.100.101` - `198.51.100.130`).
2. **Tarayıcı Kimlikleri:** Windows Chrome 128, macOS Safari 17.5, iPhone 15 Pro, Samsung Galaxy S24 ve Firefox 130 kimlikleri rastgele kullanılır.
3. **Bekleme Süresi (Düşünme Payı):** İstekler arasında insan gibi rastgele `1.0` ile `5.0` saniye arası beklenir (`between`).

### 3 Farklı Müşteri Tipi (Personalar):
| Persona | Ağırlık / Oran | Davranış Modeli | Koddaki Görevleri |
| :--- | :--- | :--- | :--- |
| **WindowShopperUser** | `weight = 7` (%70) | Vitrin Gezeni | Bir şey satın almaz. Sadece katalog gezer (`/orders`) ve sağlık kontrolü yapar (`/health`). |
| **ActiveCustomerUser** | `weight = 2` (%20) | Gerçek Alıcı | `user1` veya `yasir` şifresiyle giriş yapar, JWT token alır. Sepetine laptop, klavye, mouse veya monitör ekleyip sipariş verir (`POST /orders`). |
| **ImperfectCustomerUser** | `weight = 1` (%10) | Sakar Müşteri | Normal gezinirken ara sıra sitede olmayan eski bir ürün linkine tıklar (`/orders/outdated-item-XXX`) ve **`HTTP 404`** alır. Sisteme doğal insan gürültüsü katar. |

---

## 8. BÖLÜM: SİBER SALDIRI VE TEST SENARYOLARI (GERÇEKTE KODDA NE YAPILIYOR?)
*Kaynak Kod: `simulation/attacks.py`*

Bu bölüm, sistemdeki saldırıların "senaryo hikayesini" değil, **kod seviyesinde birebir ne yaptığını, hangi adrese gittiğini ve neyi YAPMADIĞINI** açıklar.

### 1. Kaba Kuvvet / Şifre Deneme (`run_bruteforce`)
* **Hedef Uç Nokta:** `POST http://localhost:80/auth/login`
* **Kaynak IP:** Saldırı tek bir IP adresinden (`attacker` Docker konteyneri veya çalıştığı makine) yapılır. Sahte IP kullanılmaz.
* **Kodda Ne Yapılıyor?**
  * Kod, `admin`, `root`, `support`, `yasir` kullanıcı adları ile `123456`, `secret123`, `admin123` gibi şifre ikililerini rastgele eşleştirip sisteme gönderir.
  * Kendini ele vermemek için `User-Agent: Chrome/128` ve `Referer: google.com` sahte tarayıcı başlıklarını takınır (`get_spoofed_headers`).
  * İki deneme arasında robotik sabit bir süre yerine `0.12` ile `0.32` saniye arasında rastgele bekler (Jitter).
* **Nasıl Durur?**
  * Yanlış şifrelerde sunucu `HTTP 401 Unauthorized` döner.
  * Savunma ajanı 8-12 deneme sonra bu IP'yi Nginx `blocklist.conf` dosyasına yazıp banladığında, Nginx `HTTP 403 Forbidden` yanıtı vermeye başlar.
  * Kod 403 gördüğü anda `blocked = True` der ve döngüyü kırarak denemeyi tamamen durdurur.

### 2. Asimetrik Dalgalı Boğma Saldırısı (`run_dos`)
* **Hedef Uç Nokta:** `http://localhost:80/orders`
* **Kaynak IP:** Tek bir IP adresi. (Dağıtık / DDoS değildir; tek kaynaklı DoS'tur).
* **Kodda Ne Yapılıyor?**
  * Python `threading.Thread` ile 4 ila 20 arasında eşzamanlı iş parçacığı açılır.
  * **Dalga Ritmi:** Her 4 saniyelik dilimin 3 saniyesinde sunucuya yoğun istek fırlatılır, 1 saniyesinde duraklanır (`current_sec == 3: sleep(0.1)`). Sabit kural filtrelerini şaşırtmak için bu ritim kurulmuştur.
  * **Asimetrik Yükleme:** İsteklerin %60'ı basit okuma (`GET /orders?_cb=...`) iken, **%40'ı ağır sipariş oluşturma (`POST /orders`)** isteğidir. POST istekleri arka planda Ödeme Servisi'ni de çalıştırdığı için sunucunun işlemci ve hafızasını çok daha hızlı tüketir.
  * Adres sonuna rastgele rakamlar eklenerek (`_cb=123456`) Nginx'in önbellek kullanması engellenir.

### 3. Zafiyet ve Dizin Taraması (`run_scan`)
* **Hedef:** 35 adet popüler zafiyet ve sızıntı dosya yolu.
* **Kaynak IP:** Tek bir IP adresi.
* **Kodda Ne Yapılıyor?**
  * Kod, sırayla `/.env`, `/.git/HEAD`, `/admin/backup.sql`, `/database.sql`, `/phpmyadmin`, `/wp-login.php` gibi yollara hızlı GET istekleri fırlatır (`0.08s - 0.18s` aralıkla).
  * Sistemde bu dosyalar olmadığı için Nginx veya servisler her isteğe **`HTTP 404 Not Found`** yanıtı döner.
  * Amaç sisteme sızmak değil, peş peşe çok sayıda farklı yola 404 hatası üreterek Gözlemci ajanın bunu bir "Dizin Taraması" olarak yakalayıp yakalamadığını test etmektir.
  * Nginx 403 engeli verdiği anda tarama sona erer.

### 4. Meşru İndirim İzdihamı Testi (`run_flash_crowd`)
* **Hedef Uç Nokta:** `GET http://localhost:80/orders`
* **Bu Bir Saldırı mıdır?** KESİNLİKLE HAYIR. Sistemin masum müşterileri ayırt etme yeteneğini ölçen bir "Yalancı Alarm (False Positive)" testidir.
* **Kodda Ne Yapılıyor?**
  * Kod, tek bir IP kullanmaz! Tam **30 farklı sanal müşteri IP'si** (`198.51.100.10` - `198.51.100.40`) oluşturur ve `X-Forwarded-For` başlığına rastgele dağıtır.
  * 12 iş parçacığıyla saniyede onlarca GET isteği fırlatılır.
  * Bütün istekler geçerli bir sayfaya gittiği için **yanıtların %100'ü `HTTP 200 OK` döner. Hata oranı %0'dır.**
  * Amaç: Trafik saniyede 100 isteğe fırladığında, savunma ajanının bunu DoS zannedip masum müşterileri banlamadığını, "İzdiham / Flash Crowd" teşhisi koyduğunu doğrulamaktır.

### 5. Zararlı Yazılım / Enfekte Cihaz Simülasyonu (`run_malware`)
* **Kritik Gerçek:** Zararlı yazılım kodu internetteki harici bir "korsan sunucuya" gitmez. Bütün istekler **bizim kendi Nginx Gateway (`http://localhost:80`) adresimize** gönderilir. Amaç, enfekte olmuş bir cihazın ağda bırakacağı ayak izini Gateway loglarına kaydettirmektir.
* **Kaynak IP:** `X-Forwarded-For: 172.18.0.99` (sanal enfekte host).
* **3 Eşzamanlı İş Parçacığı (Worker):**
  1. **C2 Beaconing (Kalp Atışı):** Her `0.73` ile `0.77` saniyede bir `/orders?beacon=heartbeat` adresine istek atar. Bu çok dar zaman aralığı, insan eliyle yapılamayacak kadar düzenli bir ritim (`CV < 0.12`) oluşturur.
  2. **Data Exfiltration (Veri Sızdırma):** Her `1.2` ile `1.8` saniyede bir `/orders/export` uç noktasına istek atarak sistemdeki ~35-45KB boyutundaki 150 adet sentetik sipariş kaydını indirir. Savunma ajanı bir istemcinin sürekli büyük bayt çektiğini buradan anlar.
  3. **Lateral Movement (Yanal Keşif):** Her `0.9` ile `1.5` saniyede bir iç uç noktaları (`/auth/tokens`, `/payment/keys`, `/internal/admin`) yoklar.
* Savunma ajanı robotik düzeni (düşük CV) ve yüksek veri transferini görünce bu IP'yi izole eder / banlar.

### 6. Kaos Enjeksiyonu ve Otonom İyileşme (`inject_chaos` & Self-Healing)
* **Kodda Ne Yapılıyor?**
  * `mode="fail"`: `POST http://payment-service:8000/chaos/fail?enable=true` çağrılır. Ödeme servisi kodun içindeki bir bayrağı (`chaos_state["is_failing"] = True`) açar ve bundan sonraki her ödemeye ve sağlık kontrolüne **`HTTP 500 Internal Server Error`** fırlatır.
  * `mode="latency"`: `POST http://payment-service:8000/chaos/latency?seconds=5.0` çağrılır. Ödeme servisi 5 saniye uyutulur (`time.sleep(5.0)`). Sipariş servisi 3 saniyede pes ettiği için siparişler `503` hatasıyla çöker.
* **Otonom İyileşme (Self-Healing) Mekanizması Nasıl İşler?**
  1. `agents/executor.py` içindeki `check_health()` fonksiyonu her 5 saniyede bir servisleri yoklar ve `system_state.service_health["payment-service"] = False` olarak işaretler.
  2. Bu durum telemetri raporu olarak sunulur.
  3. `agents/responder.py` içinde otomatik olarak şu teklif üretilir:
     `ActionProposal(action_type="switch_to_backup", target="order-service")`
  4. `agents/executor.py` bu teklifi infaz eder:
     `POST http://order-service:8000/admin/payment-target?target=backup`
  5. Sipariş servisi o andan itibaren ödeme adresini `http://payment-backup:8000` (Yedek Kasa) olarak günceller ve bunu `/config/payment_target.json` dosyasına yazar.
  6. **Otomatik Geri Dönüş (Recovery):** Ana ödeme servisi tamir edilip üst üste 3 sağlık kontrolünden geçerse (`payment_recovery_counter >= 3`), Executor rotayı sessizce tekrar ana servise çevirir (`switch_to_backup(False)`).

---

## 9. BÖLÜM: YAPAY ZEKA SAVUNMA EKİBİ VE ORKESTRASYON MİMARİSİ (AGENTS)
*Kaynak Kod: `agents/main.py`, `agents/models.py`, `agents/diagnostician.py`, `agents/verifier.py`, `agents/executor.py`*

Bu bölüm, sistemdeki otonom savunma karargahının teşkilat yapısını ve `agents/main.py` tarafından yönetilen asenkron işçi döngülerini açıklar.

### 1. 5 Kişilik Savunma Teşkilatı
Sistemde görevler 5 bağımsız birim arasında paylaştırılmıştır:
1. **Gözlemci (Observer - `observer.py`, `behavior.py`):** Nginx loglarını okur, son 30 saniyelik istemci istatistiklerini (istek sayısı, hata oranları, tepe hız, aralık varyasyonu CV) hesaplar ve 11 sütunluk telemetri tablosunu hazırlar.
2. **Kıdemli Tehdit Analisti (Diagnostician - `diagnostician.py` - LLM 1):** ReAct (Reasoning + Acting) mantığıyla çalışan birinci yapay zekadır. Telemetriyi inceler, gerekirse adli araçları (`inspect_ip_payloads` vb.) kullanarak delil toplar ve teşhisini (`threat_type`, `confidence`, `candidate_action`) açıklar.
3. **Bağımsız Güvenlik Müfettişi (Verifier / Critic - `verifier.py` - LLM 2):** Analist'in iddialarını denetleyen ikinci yapay zekadır (Hakim rolü). Masum müşterilerin mağdur edilmesini (False Positive) ve korumalı altyapının engellenmesini önlemekle yükümlüdür. Yetkisi: `APPROVED` (Onayla), `VETOED` (İptal et) veya `DOWNGRADED` (Hafiflet / Rate Limit uygula).
4. **Müdahale Planlayıcısı (Responder - `responder.py`):** Onaylanan kararı teknik eylem tekliflerine (`ActionProposal`) dönüştürür (Nginx'te banla, hız sınırla, yedeğe geçir).
5. **Uygulayıcı / İnfazcı (Executor - `executor.py`):** Kararları sahada icra eder: Nginx `blocklist.conf` dosyasına yazar, reload sinyali atar, süresi dolan cezaları kaldırır veya konteynerleri yeniden başlatır.

### 2. `agents/main.py` İçindeki 3 Asenkron Nöbetçi (Workers)
Tüm koordinasyon arka planda eşzamanlı çalışan 3 asenkron işçi döngüsü üzerinden yürür:

```
┌────────────────────────────────┐       ┌────────────────────────────────┐
│ 1. observation_worker (3 sn)   │       │ 2. routine_timer_worker (30 sn)│
│ Log oku, Sağlık/Karantina bak  │       │ Sakin devriye çanı             │
└───────────────┬────────────────┘       └───────────────┬────────────────┘
                │ Acil Tetikleme                         │ Rutin Devriye
                ▼                                        ▼
      ┌────────────────────────────────────────────────────────┐
      │        POSTA KUTUSU (agent_event_queue)                │
      └──────────────────────────┬─────────────────────────────┘
                                 │ Mektupları Birleştir (Coalesce)
                                 ▼
      ┌────────────────────────────────────────────────────────┐
      │ 3. agent_worker_loop (Ajan Amiri)                      │
      │ async with gpu_lock ──► run_agent_cycle() (LLM 1 & 2)  │
      └────────────────────────────────────────────────────────┘
```

1. **Hızlı Gözlemci (`observation_worker` - Her 3 Saniyede Bir):**
   * Nginx loglarının son 3 saniyesini okur (`observer.step`).
   * Konteyner sağlık kontrollerini yapar (`check_health`) ve süresi dolan IP karantinalarını kaldırır (`process_quarantines`).
   * Dashboard ekranlarının canlı akmasını sağlar. Bir anormallik gördüğünde olay kuyruğuna acil ipucu zarfı (`source="trigger"`) atar.
2. **Rutin Zamanlayıcı (`routine_timer_worker` - Her 30 Saniyede Bir):**
   * Ortamda hiçbir saldırı olmasa bile sistemin diri kalması ve jüriye/kullanıcıya canlı durum raporu sunulması için periyodik devriye zarfı (`source="routine"`) üretir.
3. **Ajan Yürütücü Döngüsü (`agent_worker_loop`):**
   * Kuyrukta (`agent_event_queue`) bekleyen zarfları dinler.
   * **Kuyruk Birleştirme (Coalescing):** Yapay zeka önceki dosyayı incelerken arkada birden fazla alarm zarfı biriktiyse hepsini tek hamlede boşaltır (`drain`). Yapay zekayı eski olaylarla meşgul etmez; en güncel duruma baktırır.
   * **Öncelik Kuralı:** Kuyrukta hem acil alarm hem rutin devriye varsa, her zaman acil alarma (`trigger`) öncelik verir.
   * **Mükerrer Soruşturma Yasağı:** Aynı IP için paralel iki ayrı soruşturma döngüsü açılmasını engeller (`active_investigating_ips`).
   * **GPU Kilidi (`gpu_lock = asyncio.Lock()`):** Ekran kartının hafızasının taşmasını önlemek için LLM 1 (Analist) ve LLM 2 (Müfettiş) modellerini sıralı olarak çalıştırır; GPU çakışmalarını sıfırlar.

### 3. Gözlemci ve Davranış Motorunun Derin Analizi (`observer.py` & `behavior.py`)
Gözlemci sistem, Nginx'in karmaşık ham JSON loglarını Yapay Zekanın önüne giden 11 sütunluk adli telemetri tablosuna dönüştürürken şu 4 aşamalı hattı işletir:

1. **Aşama 1: Ham Logların Cımbızlanması (`ObserverAgent.process_window`):**
   * Nginx'in JSON log kütüğünden her istek için 5 kritik veri çekilir:
     * `ip`: İstemci adresi (`x_forwarded_for` veya `remote_addr`).
     * `msec`: Milisaniyelik zaman damgası (aralık düzenliliği analizi için şarttır).
     * `base_endpoint`: Parametrelerden arındırılmış kök yol (Örn: `/auth/login?retry=1` ➔ `/auth/login`).
     * `status`: HTTP yanıt kodu (200, 401, 404 vb.).
     * `bytes_sent`: İstemciye aktarılan bayt hacmi.
2. **Aşama 2: 30 Saniyelik Kayan Bellek ve Süpürme (`BehaviorTracker`):**
   * Her istemci IP'si için bellekte çift uçlu bir kuyruk (`deque`) tutulur: `(t, status, base_path, bytes)`.
   * Her 3 saniyede bir `evict(now)` fonksiyonu çalıştırılır; `cutoff = now - 30` formülüyle 30 saniyeden eski olan tüm kayıtlar hafızadan anında silinir (`popleft` ve `del`). Sistem hafızası asla şişmez.
3. **Aşama 3: İleri Düzey Adli Matematik:**
   * **5 Saniyelik Zirve Darbe (`_peak_in_span`):** Son 30 saniye içindeki herhangi bir 5 saniyelik dar zaman diliminde ulaşılan en yüksek istek sayısını kayan pencereyle tespit eder. Tekil IP'nin anlık patlamalarını (DoS darbe dalgalarını) ortaya çıkarır.
   * **Varyasyon Katsayısı (`_cv = sd / m` - İnsan vs. Bot Tespiti):** İstekler arasındaki zaman farklarının (`iv = b - a`) standart sapmasının ortalamaya oranıdır. İnsanların tıklamaları doğal olarak dağınıktır (`CV > 1.0`). Ancak otomatik saldırı scriptleri ve virüsler (C2 beaconing) saat gibi ritmik tıklar (`CV < 0.12`). Bu matematiksel metrik, botları kimliklerini gizleseler bile ele verir.
4. **Aşama 4: Telemetri Tablosunun Üretilmesi (`format_telemetry_table`):**
   * Tüm bu ham metrikler derlenerek en aktif IP'den en aza doğru sıralanır ve Yapay Zekaya sunulan zengin Markdown tablosu inşa edilir.

### 4. Kıdemli Tehdit Analisti ve ReAct Adli İnceleme Döngüsü (LLM 1)
*Kaynak Kod: `agents/diagnostician.py`, `agents/tools.py`, `agents/agent_loop.py`*

Gözlemcinin telemetri tablosu doğrudan Kıdemli Tehdit Analisti Yapay Zekasının (LLM 1) önüne gelir. Model serbest bir sohbet botu gibi değil, katı bir **ReAct (Reasoning + Acting)** döngüsüyle çalışır.

1. **ReAct Düşünce ve Eylem Akışı:**
   * Model her adımda zorunlu olarak `{thought, action, action_input}` JSON nesnesi üretir (`thought` daima eylemden önce gelir).
   * **Düşünce (Thought):** Tabloyu analiz eder ve şüpheli bir durum için hipotez kurar (en fazla 2 cümle).
   * **Eylem (Action):** Durumu aydınlatmak için adli araç çağırır veya eldeki veriler yeterliyse doğrudan `final_decision` seçer.
   * **Gözlem (Observation):** Aracın döndürdüğü sonucu okur ve muhakemesini günceller.
2. **Adli Araçların Sağladığı Ekstra Veriler (`agents/tools.py`):**
   * Araçlar, tablodaki sayıları tekrarlamaz; doğrudan sunucu belleğinden ve canlı ağdan **tabloda yer almayan yeni adli kanıtlar** çıkarır:
     * `inspect_ip_payloads`: Hedef IP'nin son isteklerinin tam adresini (`/?_cb=...` veya `?beacon=...`), HTTP metodunu (`GET` / `POST`) ve gerçek `User-Agent` (Tarayıcı kimliği) başlığını dökümler.
     * `check_service_latency`: Mikroservise anlık canlı HTTP GET pingi atarak yanıt gecikmesini milisaniye (`latency_ms`) cinsinden canlı ölçer.
     * `check_allowlist`: Docker soketine (`docker.from_env()`) bağlanarak IP'nin korumalı bir iç servis olup olmadığını canlı sorgular.
     * `query_ip_history`: Son 10 penceredeki (5 dakikalık) geçmiş sabıka kaydını dökümler.
3. **Prompt Profesyonelliği ve Şema Kısıtı:**
   * Sistem isteminde hiçbir gereksiz laf kalabalığı yoktur. 6 tehdit türünün (NORMAL, FLASH_CROWD, DOS, BRUTEFORCE, SCANNING, MALWARE) operasyonel tanımlarını içerir.
   * Gereksiz araç çağrısını önleyen kural içerir: *"Tablo karar vermek için yeterliyse gereksiz araç çağırma; doğrudan nihai kararını ver."*
   * Ollama GBNF ve Gemini responseSchema ile modelin sadece şemaya uygun JSON üretmesi garanti edilir.
4. **Döngü Emniyet Kilidi (`AGENT_MAX_STEPS = 4`):**
   * Analist yapay zeka sonsuz döngüye girip sistemi kilitleyemez.
   * `agent_loop.py` dosyasında adım sınırı tam **4 adımdır**.
   * Model ilk 3 adımda araç çağırabilir; ancak 4. adıma ulaşıldığında kod modele `force_final_decision=True` bayrağını dayatır:
     `[DİKKAT: Bu son adımdır (4/4). Başka araç çağıramazsın. ŞİMDİ final_decision vermek zorundasın.]`
   * Araç düğmesi kapatılır ve model 4. adımda mecburen kararını üretir.
5. **Nihai Çıktı: İddianame Raporu (`IndictmentReport`):**
   * Karar şu zorunlu alanlarla Müfettiş'e gönderilir: `threat_type`, `is_threat` (boolean), `confidence` (0.0-1.0), `target_ip`, `candidate_action` (`block_at_gateway`, `rate_limit`, `isolate`, `observe`), `reason` ve `forensic_evidence`.

### 5. Bağımsız Güvenlik Müfettişi ve Müzakere Mekanizması (LLM 2)
*Kaynak Kod: `agents/verifier.py` ve `agents/responder.py`*

Analist (LLM 1) tarafından hazırlanan iddianame, doğrudan infaza gitmez; bağımsız bir denetçi olan Güvenlik Müfettişinin (LLM 2 - Hakim rolü) önüne gelir.

1. **Müfettişin 3 Temel Denetim Kriteri:**
   * **Masum Kullanıcı / İzdiham Koruması:** Analist yoğun trafiği (Flash Crowd) yanlışlıkla DoS sanıp masum müşterileri banlamaya mı çalışıyor? (Yalancı Alarm Önleme).
   * **Korumalı Altyapı Denetimi:** Suçlanan hedef bizim Nginx kapımız, iç servislerimiz veya izinli Locust trafiğimiz mi?
   * **Delil Tutarlılığı:** Analist'in sunduğu adli kanıtlar ceza talebini karşılamaya yetiyor mu?
2. **Müfettişin Verebileceği 3 Hüküm (`verdict`):**
   * `APPROVED` (Onaylandı): Deliller sağlam, hedef suçlu ve korumasız dış istemci. İnfaz emri verilir.
   * `VETOED` (Reddedildi): Kanıt yetersiz, masum izdiham şüphesi var veya hedef korumalı altyapı. Karar iptal edilir.
   * `DOWNGRADED` (Cezayı Hafiflet): Şüphe var ancak tam engelleme ağır bulunmuştur; eylem `rate_limit` (hız sınırlama) seviyesine indirilir.
3. **Sistemdeki 6 Farklı Eylem Türü (Action Types):**
   * Savunma sistemi yalnızca ban atmakla sınırlı değildir; tam 6 eylem kabiliyeti vardır:
     1. `block_at_gateway`: IP'yi Nginx `blocklist.conf` dosyasına yazar (`HTTP 403 Forbidden`).
     2. `rate_limit`: IP'yi Nginx `ratelimit.conf` dosyasına yazar. **Sadece ve sadece o IP'ye özeldir!** (`rate=2r/s burst=3`). Diğer masum müşteriler normal hızda saniyede 100 istek atmaya devam eder.
     3. `isolate`: Enfekte iç casus yazılımlar (`MALWARE`) için konteyneri ağdan izole eder.
     4. `observe`: Temiz veya indirim izdihamı trafiğinde güvenli izleme modunda kalır; kimseyi engellemez.
     5. `switch_to_backup`: Ödeme kasası arızalandığında sipariş servisini yedek kasaya aktarır (Self-Healing).
     6. `restart_service`: Sağlık kontrolünden geçemeyen Docker konteynerini yeniden başlatır.
4. **Tur 2: İki Model Arasındaki Müzakere / Revizyon Döngüsü:**
   * Eğer Müfettiş ilk turda kararı VETO ederse, dosya çöpe gitmez; `MAX_REVISION_TURNS = 2` kuralı işletilir:
     * Müfettiş veto gerekçesini yazar: *"Bu adam masum bir indirim müşterisi olabilir, delilin zayıf."*
     * Analist veto gerekçesini okur (`case_prompt` içinde veto gerekçesi açıkça iletilir).
     * Analist Tur 2'de adli araçları tekrar çalıştırır; ya iddiasını ispatlayan somut yeni bir delil sunar ya da cezada indirime giderek (örneğin banlamaktan vazgeçip `rate_limit` önererek) uzlaşır.
     * Müfettiş revize edilen teklifi tekrar denetler. 2 turun sonunda uzlaşılamazsa veto kesinleşir ve sistem güvenli `observe` moduna geçer.
5. **Kırmızı Çizgi Koruması (Hardcoded Safety Net):**
   * Her iki yapay zeka modeli de halüsinasyon görüp ortaklaşa `gateway` veya `localhost` adresini engellemeye karar verse bile; `responder.py` kodundaki çelik kalkan devreye girer:
     `if action_target in ALLOWLIST: approved_by_guardrails=False`
   * Karar kod seviyesinde yırtılıp atılır ve sistemin kendi kendini vurması (Self-Harm) kesin olarak engellenir.

### 6. Uygulayıcı ve Saha İnfaz Mekanizması (Executor)
*Kaynak Kod: `agents/executor.py`*

Yapay Zeka Mahkemesinden (Analist ve Müfettiş) onaylanan kararları sahada icra eden, dosyaları güncelleyen ve altyapıyı yöneten sınıftır.

1. **Kapıyı Kilitleme İnfazı (`block_ip`):**
   * **IP Doğrulama:** Gelen metnin geçerli bir IPv4/IPv6 formatında olup olmadığını (`ipaddress.ip_address`) doğrular; geçersiz formatları reddeder.
   * **Kural Yazımı:** `/etc/nginx/conf.d/blocklist.conf` dosyasına `deny <IP>;` satırını ekler.
   * **Sıfır Kesintiyle Yenileme (`_reload_nginx`):** Nginx konteynerini kapatıp açmaz (mevcut müşterilerin bağlantısı kopmasın diye). Bunun yerine Docker üzerinden `container.exec_run("nginx -s reload")` komutunu fırlatır. Kural milisaniyeler içinde sıfır kesintiyle devreye girer. Saldırganın bir sonraki isteği `HTTP 403 Forbidden` ile engellenir.
2. **Dinamik Hız Sınırlama İnfazı (`rate_limit_ip`):**
   * Cezası hafifletilen (`DOWNGRADED`) şüpheliler için `/etc/nginx/conf.d/ratelimit.conf` dosyasına `<IP> 1;` yazar ve Nginx'i reload eder.
   * Nginx, sadece o IP'nin hızını saniyede 2 isteğe (`rate=2r/s burst=3`) kilitler; diğer müşteriler etkilenmez.
3. **Karantina Yaşam Süresi ve Otomatik Tahliye (`process_quarantines`):**
   * Cezalar kalıcı/müebbet değildir. Her engellemeye bir **yaşam süresi (TTL - varsayılan 30 saniye)** tanımlanır.
   * Gözlemci her 3 saniyede bir `process_quarantines` fonksiyonunu tetikler.
   * Süresi dolan IP'ler için `release_ip` ve `release_rate_limit` fonksiyonları çalışır; ilgili satırlar dosyalardan silinir ve Nginx reload edilerek istemci affedilir. Saldırgan tekrar suç işlerse sistem onu anında yeniden yakalar.
4. **Self-Healing Konteyner Tamiri ve Yedeğe Geçiş:**
   * **Konteyner Yeniden Başlatma (`restart_container`):** `/var/run/docker.sock` köprüsü üzerinden Docker motoruna bağlanır ve arızalanan mikroservise 5 saniye zaman aşımlı `container.restart()` komutu gönderir.
   * **Yedek Kasaya Aktarma (`switch_payment_backup`):** Sipariş Servisi'ne `POST /admin/payment-target?target=backup` isteği atarak siparişlerin yedek ödeme servisine gitmesini sağlar.
   * **Otonom Normale Dönüş:** Ana kasa üst üste 3 kontrol boyunca sağlıklı kalırsa (`payment_recovery_counter >= 3`), Executor rotayı otomatik olarak tekrar ana kasaya (`switch_to_backup(False)`) çevirir.

### 7. Ortak Sistem Hafızası ve Kara Kutu (`agents/state.py` - `SystemState`)
Sistemde harici bir veritabanı olmadığı için Gözlemci, Analist, Müfettiş, Uygulayıcı ve Dashboard'un ortaklaşa okuyup yazdığı tekil nesnedir (`Singleton` mimarisi).

1. **Halka Tamponlar (Ring Buffers - Bellek Şişmesini Önleme):**
   * `window_history`: Sadece son 100 pencereyi saklar (`max 100`). Dashboard grafikleri bu tampondan beslenir.
   * `raw_requests_buffer`: Sadece son 1000 ham HTTP isteğini saklar. Analistin `inspect_ip_payloads` aracı bu tamponda adli arama yapar.
   * `cycles`: Son 30 yapay zeka karar döngüsünü saklar.
2. **Saatli Ceza Defteri (`active_quarantines` & `active_rate_limits`):**
   * Engellenen veya hız sınırına alınan her IP, cezasının biteceği milisaniyelik zaman damgasıyla buraya kaydedilir (`target -> expires_at`). Otomatik af sayaçları buradan yönetilir.
3. **Canlı Sağlık Panosu ve Yönlendirme:**
   * `service_health`: 5 mikroservisin sağlık durumunu canlı olarak tutar.
   * `payment_backup_active`: Ödeme trafiğinin yedek kasada mı ana kasada mı olduğunu tek bir bayrakla yönetir.
4. **Canlı Düşünce Defteri (`scratchpad`):**
   * Ajanların her düşünce ve adımı `log_thought` fonksiyonuyla buraya yazılır. Dashboard ekranında canlı canlı akan yapay zeka düşünce akışı buradan okunur.
5. **Taban Çizgisi Zehirlenmesi Koruması (Baseline Poisoning Protection):**
   * Kodun 85. satırında: Normal trafik taban çizgisi (`baseline_payload_bytes`) sadece **sistem alarm altında değilken ve temiz istemcilerden** toplanır. Bir saldırgan sinsi sinsi sisteme veri yükleyerek sistemin "normal" tanımını zehirleyemez.

---

## 10. BÖLÜM: KRİTİK ALTYAPI VE KARARLILIK MEKANİZMALARI

### 1. Kayan Pencere (Sliding Window) ve Bellek Yönetimi
*Kaynak Kod: `agents/behavior.py` (`BehaviorTracker.evict`)*
* **Soru:** Sistem saatlerce çalıştığında bu 5 kullanıcının logları üst üste yığılıp sistemi kilitlemez mi veya yanlış alarma yol açmaz mı?
* **Cevap:** Hayır. Kodda `BEHAVIOR_WINDOW_SECONDS = 30` saniyelik bir kayan pencere tanımlanmıştır. 
* `evict()` fonksiyonu, sistemdeki olayları incelerken **30 saniyeden daha eski olan her hareketi hafızadan siler (`popleft` ve `del`)**. Sistem her an yalnızca son 30 saniyelik dilimi inceler; veri yığılması yaşanmaz.

### 2. Log Dosyası Kitap Ayracı (`last_pos`)
*Kaynak Kod: `agents/observer.py`*
* Gözlemci ajan, log dosyasını her döngüde en baştan okumaz.
* En son kaldığı dosya bayt konumunu (`self.last_pos`) saklar. Yeni döngüde doğrudan o noktaya atlar (`seek`) ve sadece o 3 saniye içinde yazılmış yeni 2-3 satırı okur.

### 3. Beyaz Liste Koruması (Allowlist)
*Kaynak Kod: `agents/config.py`*
* `ALLOWLIST` kümesinde `gateway`, `auth-service`, `order-service`, `locust` ve `locust-traffic` tanımlıdır.
* Savunma ajanına kesin kuralla bildirilmiştir: Bu altyapı bileşenleri ne kadar yoğun istek atarsa atsın, **asla engellenemez veya karantinaya alınamaz**.

---

## 11. BÖLÜM: TEKNİK TERİMLER SÖZLÜĞÜ

1. **Mikroservis (Microservice):** Tek büyük bir yazılım yerine, her işi yapan bağımsız küçük programların (Giriş, Sipariş, Ödeme) bir arada çalışması.
2. **Reverse Proxy (Ters Vekil Sunucu - Nginx):** Binanın girişindeki güvenlik görevlisidir. Dışarıdan gelen herkesi karşılar ve gitmek istediği iç odaya yönlendirir.
3. **Port (Ağ Kapısı):** Bir sunucunun dış dünya ile iletişim kurduğu sanal kapı numaralarıdır (Örn: Web için 80, servisler için 8000).
4. **JWT (JSON Web Token):** Giriş yaptıktan sonra kullanıcıya verilen, süresi ve yetkileri içine yazılmış dijital kimlik kartıdır.
5. **Hash ve Salt (Özet ve Tuzlama):** Şifreyi tanınmaz bir matematiksel koda çevirme (Hash) ve bu kodun tahmin edilmesini imkansız kılmak için içine gizli bir kelime karıştırma (Salt) işlemidir.
6. **Failover (Yedeğe Geçiş):** Ana çalışan sistem bozulduğunda işin anında hazırda bekleyen yedek sisteme devredilmesidir.
7. **Timeout (Zaman Aşımı):** Bir servisin diğerinden cevap beklerken sonsuza kadar donup kalmasını önleyen süre sınırıdır (Bu projede 3 saniyedir).
8. **Sliding Window (Kayan Pencere):** Sistemin hafızasında geçmişin tamamını değil, yalnızca belirli bir zaman aralığını (bu projede son 30 saniye) tutan hareketli bellek penceresidir.
9. **Allowlist (Beyaz Liste):** Sistemde hiçbir şart altında engellenmeyecek güvenilir dost unsurların listesidir.
10. **Chaos Engineering (Kaos Mühendisliği):** Sistemin dayanıklılığını ve kendini onarma reflekslerini test etmek için bilerek ve kontrollü olarak sistemde arıza çıkarma pratiğidir.
11. **ReAct Döngüsü (Reasoning + Acting):** Yapay zekanın önce durumu muhakeme etmesi (Düşünce), sonra gerekirse adli araçları çalıştırması (Eylem) ve nihai karara varması sürecidir.
12. **Coalescing (Kuyruk Birleştirme):** Ajan meşgulken gelen birden fazla alarmı tek bir dosyada harmanlayarak yapay zekanın eski olaylarda takılıp kalmasını önleme tekniğidir.
13. **GPU Lock (Ekran Kartı Kilidi):** İki büyük yerel modelin aynı anda GPU'ya yüklenip hafızayı patlatmasını önleyen sıralı çalıştırma kilididir.
14. **JSON Parsing (JSON Ayrıştırma):** Nginx'in metin halindeki log çıktısını Python programının işleyebileceği sözlük ve değişkenlere dönüştürme işlemidir.
15. **Deque (Çift Uçlu Kuyruk):** Her iki ucundan da çok hızlı eleman eklenip çıkarılabilen, 30 saniyelik kayan bellek süpürgesi (`evict`) için optimize edilmiş Python veri yapısıdır.
16. **Standart Sapma (Standard Deviation):** İstek aralıklarının ortalamadan ne kadar saptığını ölçen istatistiktir (İnsan davranışları çok sapar, botlar neredeyse hiç sapmaz).
17. **Varyasyon Katsayısı (Coefficient of Variation - CV):** Standart sapmanın ortalamaya bölünmesidir (`sd / m`). İnsan tıklamalarını (`CV > 1.0`) otomatik saldırı botlarından ve virüslerden (`CV < 0.12`) matematiksel kesinlikle ayırt eder.
18. **Graceful Reload (`nginx -s reload`):** Sunucu konteynerini kapatıp açmadan, mevcut istemcilerin bağlantılarını koparmadan ayar dosyalarını mikrosaniyede devreye alma işlemidir.
19. **TTL (Time-To-Live / Karantina Süresi):** Bir güvenlik engelinin sistemde kaç saniye geçerli kalacağını belirleyen sayaçtır (Bu projede 30 saniye sonra otomatik af uygulanır).
20. **Docker Daemon Soketi (`/var/run/docker.sock`):** Konteyner içindeki savunma ajanının ana işletim sistemindeki Docker motoruyla konuşup konteynerleri yeniden başlatmasını sağlayan köprüdür.
21. **Singleton Pattern (Tekil Nesne Deseni):** Tüm sistem bileşenlerinin aynı ortak hafıza defterini (`system_state`) okuyup yazmasını sağlayan merkezi yazılım mimarisidir.
22. **Ring Buffer (Halka Tampon):** Sabit boyutlu dairesel kuyruktur; kapasite dolduğunda en eski kayıtları otomatik silip en yenileri ekleyerek RAM şişmesini önler.
23. **Baseline Poisoning (Taban Çizgisi Zehirlenmesi):** Bir saldırganın sisteme sinsi sinsi veri enjekte ederek yapay zekanın "neyin normal olduğunu" unutturmaya çalışma taktiğidir (Kodda alarm anında taban güncellemesi kilitlenerek buna karşı aktif koruma sağlanır).

---

## 12. BÖLÜM: TAMAMLANAN MİMARİ GELİŞTİRMELER (ÖNYARGISIZ VE TAM OTONOM GEÇİŞ)
*Kaynak Kodlar: `agents/main.py`, `agents/diagnostician.py`, `agents/behavior.py`*

Bu bölümde, projenin akademik savunmasında hocaların ve jürinin itiraz edebileceği tüm deterministik/kuralcı unsurlar temizlenmiş ve **%100 saf bilişsel ajan mimarisi** sahaya yansıtılmıştır.

### 1. Model Önyargısının Önlenmesi (Anchoring Bias Çözüldü):
* **Eski Sorun:** Gözlemci, kurallara bakarak alarm gerekçesine peşin peşin `f"{f['threat_type']} kanıtı"` yazıyor ve `candidate_ip` adresini yapay zekaya doğrudan teslim ediyordu. Bu durum modelin aklını çeliyor (çıpalama önyargısı) ve kararı modelin değil kuralın verdiği izlenimini yaratıyordu.
* **Uygulanan Çözüm:**
  * `agents/main.py` içerisindeki peşin hükümlü saldırı ismi üretimi kaldırıldı. Alarm durumlarında sisteme yalnızca tarafsız bir `"Olağan Dışı Ağ Telemetrisi Saptandı"` uyarısı iletilir.
  * `agents/diagnostician.py` içerisinden kural bazlı `findings` listesinden şüpheli IP çekme kodu kaldırıldı.
  * Analist modeli (LLM 1), sadece ham telemetri matrisini (`format_telemetry_table`) ve ham metrikleri görür. Şüpheli IP'yi tespit etme, adli araçları çalıştırma ve saldırı türünü (`BRUTEFORCE`, `DOS`, `SCANNING`, `MALWARE`, `FLASH_CROWD`) teşhis etme işini **tamamen kendi özgür aklıyla** yürütür.

### 2. Deterministik Tetikleyicilerin Kaldırılması & Çift Fazlı Devriye Mimarisi:
* **Eski Sorun:** Sistem `BF_MIN_401 = 8` veya `DOS_MIN_REQ_5S = 75` gibi sabit if/else kurallarıyla saldırı zili çalıyordu. (Hoca eleştirisi: *"Saldırıyı kural yakalıyor"*).
* **Uygulanan Çözüm (Çift Fazlı Sistem):**
  1. **Barış Zamanı (Normal / Locust Trafiği):**
     * Laptop donanımını (GPU/CPU) yormamak ve fanları bağırtmamak için sistem her **30 saniyede bir** periyodik otonom devriye (`routine_timer_worker`) yapar.
     * Bu rutin devriyede model Locust kullanıcılarının dengeli alışveriş trafiğini görür ve güvenli `NORMAL` (`candidate_action: observe`) kararını verir.
  2. **Test / Saldırı Zamanı (Jüri Demosu & Anında Uyanma):**
     * Jüriye veya hocaya test gösterilirken 30 saniye boyunca devriyenin beklenmesi sunum akışını bozar.
     * Bu nedenle, kullanıcı panelden veya API'den bir saldırı simülasyonu başlattığında (`/api/simulation/attack`); simülasyon servisi kuyruğa anında hafif bir `"Laboratuvar Deneyi Başlatıldı (Canlı Ağ Analizi)"` uyandırma sinyali gönderir.
     * **Kritik Güvence:** Bu sinyalde saldırının türü (`dos`, `bruteforce` vb.) veya hedef IP asla bulunmaz! Ajan anında uyanır, saf telemetri tablosunu inceler ve saldırıyı ReAct adımlarıyla sıfırdan kendisi bulup infaz eder.

### 3. Çift LLM Çağrısı ve Hatalı Kodun Temizlenmesi:
* `agents/main.py` içerisindeki tanımlanmamış ve yapay zeka kararını sonradan anlatmaya çalışan hatalı `diagnostician.narrate` satırları temizlendi.
* Analist ve Müfettiş modellerinin özgün ReAct döngüleri (düşünce, araç çağırma ve gerekçe adımları) doğrudan sistem hafızasına ve paneline aktarıldı. Karar döngüsü sıfır yapay manipülasyonla tam otonom hale getirildi.

---

## 13. BÖLÜM: DİJİTAL KONTROL MERKEZİ (DASHBOARD) VE YENİDEN TASARIM MİMARİSİ
*Kaynak Kodlar: `dashboard/src/app/page.tsx`, `dashboard/src/app/TopologyFlow.tsx`*

Kullanıcının ve jürinin doğrudan gördüğü vitrin ekranıdır. Projenin önceki sürümündeki göz yorucu, oyuncu tarzı (gamer/neon) ışıltılar tamamen ayıklanmış; yerine kurumsal bir **Siber Güvenlik Operasyon Merkezi (SOC - Security Operations Center)** sadeliği getirilmiştir.

### 1. Tasarım Felsefesi ve Yapılan Sadeleştirmeler:
1. **Sıfır Işıltı ve Göz Yorgunluğu:**
   - Dikkat dağıtan yanıp sönen animasyonlar (`animate-ping`), sürekli titreyen neon gölgeler (`shadow-rose-500/10`) ve renkli arka plan parıltıları kaldırılmıştır.
   - Yüksek kontrastlı koyu gri ve lacivert paneller (`slate-900`, `slate-950`), 1 piksellik belirgin kenarlıklar (`border-slate-800`) ve net monospace sayılar kullanılmıştır.
2. **Ağır Tuval (Canvas) Yerine Canlı Servis Durum Tablosu:**
   - Önceki sürümde bulunan ağır, kaydırmalı ve gecikmelere sebep olabilen ReactFlow çizim tuvali sadeleştirilmiştir.
   - Yerine sistemdeki 5 Docker konteynerinin gerçek sağlık durumunu ve rota akışını doğrudan gösteren yüksek bilgi yoğunluklu iki sekmeli bir panel (`TopologyFlow.tsx`) entegre edilmiştir.

### 2. Canlı Servis Takip ve Kendi Kendini İyileştirme (Self-Healing) Paneli:
Panel, jüriye mikroservis mimarisinin ve otomatik iyileştirmenin nasıl çalıştığını 1 saniyede ispatlar:
1. **Dış Trafik Kaynakları:**
   - **Meşru Trafik (Locust):** 5 eşzamanlı kullanıcı, 30 IP havuzu, sürekli sipariş ve oturum trafiği.
   - **Saldırgan (Attacker):** İzole ağda beklemede veya yürütülen saldırı adı.
2. **5 Temel Konteynerin Canlı Durumu:**
   - **Nginx Gateway (Port 80):** Dışa açık tek kapı, dinamik IP blok listesi kural sayısı.
   - **Kimlik Servisi (Port 8001):** HS256 JWT oturum ve token doğrulama sağlığı (`200 OK`).
   - **Sipariş Servisi (Port 8002):** İş mantığı ve aktif ödeme rotası hedefi (`payment-service` veya `payment-backup`).
   - **Birincil Ödeme (Port 8003):** Normalde aktif ve sağlıklı; kaos enjeksiyonunda anında `ÇÖKTÜ (500 Enjekte Edildi)` durumuna geçer.
   - **Yedek Ödeme (Port 8004):** Normalde `Warm Standby (Hazır Beklemede)`; birincil servis çöktüğünde anında sarı/yeşil renkte `⚡ DEVREDE (FAILOVER AKTİF - %100 YÖNLENDİRİLDİ)` durumuna geçer.
3. **Self-Healing Durum Çubuğu:**
   - Jüri "Ödemeyi Çökert" butonuna bastığı an; Sipariş Servisinin rotayı yedek servise geçirdiği ve müşterilerin sipariş vermeye kesintisiz devam ettiği canlı metin ve rozetlerle gösterilir.

### 3. Gerçek Zamanlı Metrik Şeridi (KPI Kartları):
Gözlemci ajanın her 3 saniyede bir topladığı gerçek verileri gecikmesiz gösterir:
* **Trafik Hızı (RPS):** Canlı saniye başına istek sayısı (Örn: `12.4 req/s`).
* **Tekil İstemci Sayısı:** Ağdaki aktif IP sayısı ve en çok yük oluşturan IP'nin istek hacmi.
* **Hata Oranları:** Genel HTTP 4xx/5xx oranı ve özellikle Brute-Force tespitinde kritik olan 401 yetki hatası yüzdesi.
* **Aktif Bloklama:** Nginx seviyesinde şu an engelli olan IP sayısı.
* **Canlı Trafik Dalgası (Sparkline):** Son 60 kayan pencerenin saniye başına istek eğrisini çizen minimal SVG dalga formu.
* **Gecikme Paneli:** LLM teşhis süresi (sn), Nginx kural icra süresi (ms) ve Allowlist koruma durumu.

### 4. Jüri Sunum ve Test Kontrolcüsü (Canlı Demo Merkezi):
Sunum anında jüriye senaryoları sırayla yaşatmak için 3 kategoriye ayrılmıştır:
1. **Siber Güvenlik Testleri (5 Adım):**
   - `1. Dalgalı DoS (Pulsating Wave)` -> Sinsi darbe dalgaları ve asimetrik ağır POST yükü.
   - `2. Akıllı Brute-Force (Credential Stuffing)` -> Sahte Chrome User-Agent, değişken jitter ve sızıntı sözlüğü.
   - `3. OWASP Dizin Keşfi (Fuzzing)` -> Wordlist ile hassas (.env, git, sql) uç nokta taraması.
   - `4. Meşru İzdiham (Flash Crowd)` -> 12+ tekil müşteri, %0 hata oranı (Müfettiş'in Analist'i VETO etme testi).
   - `5. Enfekte Host (Malware C2 & Sızıntı)` -> Sabit C2 beaconing ve büyük veri sızdırma.
2. **Kendi Kendini İyileştirme (Self-Healing):**
   - `⚠️ Ödemeyi Çökert` -> Birincil kasayı bozar, failover'ı tetikler.
   - `🔄 Ödemeyi Kurtar` -> Birincil kasayı onarır, trafiği normale döndürür.
3. **Sistemi Sıfırla (State Reset):**
   - Testler arasında geçmiş pencere tamponlarını, hafızayı ve karantinaları sıfırlayarak bir sonraki testin tertemiz bir ortamda başlamasını sağlar.

### 5. Çok Ajanlı Karar Döngüleri (Multi-Agent Audit Log):
Ajanların kapalı devre muhakeme akışını ve ReAct adımlarını kronolojik olarak listeler:
1. **Kompakt Görünüm:**
   - Döngü ID, Zaman damgası, Tehdit/Güvenli rozeti, Rutin/Olay-tetikli ayrımı, Varsa Müzakere Turu (Tur 2), Varsa Kırmızı Çizgi Reddi, Adım süreleri (Gözlem, LLM, İcra) ve toplam süre.
2. **Genişletilmiş Detay Görünümü (4 MAPE-K Adımı):**
   - **Gözlem (Observer):** Pencere telemetri özeti ve anomali ipuçları.
   - **Saldırı Analisti (LLM 1):** Teşhis sonucu, güven yüzdesi (`%95 Güven`), adli delil özeti ve adım adım ReAct kronolojisi (💭 Düşünce -> 🛠️ Araç Çağrısı ve Parametreleri -> 👁️ Gözlem Sonucu -> 🏁 Nihai Karar). Varsa Tur 1 veto edilen analiz taslağı.
   - **Güvenlik Müfettişi (LLM 2):** Hüküm (`APPROVED` / `VETOED` / `DOWNGRADED`), Kırmızı Çizgi & Allowlist denetimi, varsa Veto gerekçesi.
   - **Ağ Uygulayıcısı (Executor):** Nginx Gateway veya Docker altyapısında icra edilen somut eylem ve icra süresi (ms).
   - **Süre Dağılım Çubuğu:** Her adımın toplam süre içerisindeki yüzdesel dağılımını gösteren renkli ince bar.
