# 04. Savunma Ajanları, Karar Mantığı ve Güvenlik Sınırları

## 1. Otonom Savunma Ajanları ve Rolleri

Sistemde savunma görevleri uzmanlaşmış 5 ajan bileşeni arasında paylaştırılmıştır:

### A. Gözlemci Ajan (Observer)
* **Kaynak:** [`agents/observer.py`](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/agents/observer.py) ve [`agents/behavior.py`](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/agents/behavior.py)
* **Görevi:** Nginx log dosyasını (`access.json.log`) arka planda sürekli okur. Sabit 3 saniyelik pencereler (`WINDOW_SIZE_SECONDS = 3`) ile genel sistem metriklerini hesaplar. Aynı zamanda 30 saniyelik kayan pencere (`BEHAVIOR_WINDOW_SECONDS = 30.0`) tutarak her istemci IP'si için 24 özniteliği çıkarır ve 8 adımlık sekans tamponunda biriktirir.

### B. Teşhis Analisti (Diagnostician)
* **Kaynak:** [`agents/diagnostician.py`](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/agents/diagnostician.py)
* **Görevi:** En aktif veya şüpheli istemcinin 8 adımlık öznitelik tensörünü CyberHybridNet derin öğrenme motoruna sunar. Modelden gelen sınıf olasılıklarını ve dikkat ağırlıklarını derleyerek gerekçeli bir suçlama raporu (`IndictmentReport`) üretir.

### C. Güvenlik Denetçisi / Müfettiş (Verifier)
* **Kaynak:** [`agents/verifier.py`](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/agents/verifier.py)
* **Görevi:** Teşhis Analisti'nin iddiasını bağımsız güvenlik süzgeçlerinden geçirir. Korumalı altyapıyı, meşru müşteri izdihamını ve modelin güven skorunu denetler; kararı onaylar (`APPROVED`), hafifletir (`DOWNGRADED`) veya veto eder (`VETOED`). Denetim raporunu (`VerificationReport`) üretir.

### D. Müdahale Koordinatörü (Responder)
* **Kaynak:** [`agents/responder.py`](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/agents/responder.py)
* **Görevi:** Denetçinin nihai hükmüne göre somut eylem teklifleri (`ActionProposal`) oluşturur. Mikroservislerin sağlık durumunu takip ederek çöken servisler için yeniden başlatma veya yedek servise geçiş planlar.

### E. Uygulayıcı / İcra Motoru (Executor)
* **Kaynak:** [`agents/executor.py`](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/agents/executor.py)
* **Görevi:** Onaylanan kararları altyapıda fiilen uygular. Nginx `blocklist.conf` dosyasına IP engeli yazar ve reload eder, `ratelimit.conf` ile hız sınırı koyar, Docker API ile enfekte konteyneri karantinaya alır veya ödeme rotasını yedek servise yönlendirir.

---

## 2. Karar Mantığı ve Nöral Güven Eşikleri

Model bir tehdit tespit ettiğinde, Güvenlik Denetçisi modelin güven skorunu (`confidence`) üç kademeli bir eşik kontrolünden geçirir ([`agents/verifier.py:286-299`](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/agents/verifier.py#L286-L299)):

1. **Düşük Güven ($conf < 0.65$):**
   * **Hüküm:** `DOWNGRADED` (Hafifletildi)
   * **Onaylanan Eylem:** `observe` (Gözlemde kal)
   * **Mantık:** Model yeterince emin değildir; yanlış bir engellemeyle masum kullanıcıyı mağdur etmemek adına aktif müdahale yapılmaz, durum izlemeye alınır.
2. **Orta Güven ($0.65 \le conf < 0.82$):**
   * **Hüküm:** `DOWNGRADED` (Hafifletildi)
   * **Onaylanan Eylem:** `rate_limit` (Hız sınırlaması)
   * **Mantık:** Şüphe vardır ancak tam engelleme için risklidir. IP tamamen yasaklanmaz, Nginx üzerinde saniyede azami 2 istek sınırına (`2 req/s`) tabi tutulur.
3. **Yüksek Güven ($conf \ge 0.82$):**
   * **Hüküm:** `APPROVED` (Onaylandı)
   * **Onaylanan Eylem:** Analistin önerdiği eylem (DoS, Brute-Force ve Tarama için `block_at_gateway`; Zararlı Yazılım için `isolate`).
   * **Mantık:** Tehdit adli delillerle doğrulanmıştır; tam koruma eylemi icra edilir.
4. **Meşru Trafik (`NORMAL` veya `FLASH_CROWD`):**
   * **Hüküm:** `APPROVED`
   * **Onaylanan Eylem:** `observe` (Kesintisiz serbest akış, 0 engelleme).

---

## 3. Aşılmaz Güvenlik Kuralları (Guardrails ve Kırmızı Çizgiler)

Yapay zekanın hatalı bir kararla sistemi kilitlemesini (kendi kendine zarar verme / self-harm) önlemek için kod düzeyinde çalışan aşılmaz 5 kırmızı çizgi kuralı tanımlanmıştır:

### Kural 1: Kritik Altyapı Koruma Listesi (Allowlist)
* **Kaynak:** [`agents/config.py:96-111`](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/agents/config.py#L96-L111), [`agents/verifier.py:197`](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/agents/verifier.py#L197), [`agents/executor.py:213`](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/agents/executor.py#L213)
* `ALLOWLIST` kümesinde yer alan bileşenler (`127.0.0.1`, `::1`, `localhost`, `gateway`, `nginx-gateway`, `auth-service`, `order-service`, `payment-service`, `payment-backup`, `defense-agent`, `host.docker.internal`, `locust`, `locust-traffic`, `traffic-generator`) **asla engellenemez ve asla izole edilemez**.
* Model bu IP'lerden birini suçlasa dahi, Denetçi kararı anında **`VETOED`** eder ve durumu `is_red_line_rejection = True` olarak denetim kütüğüne işler.

### Kural 2: Blok Taşkını Koruması (Anti-Flood Guardrail)
* **Kaynak:** [`agents/executor.py:220-226`](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/agents/executor.py#L220-L226)
* Sistem, son 60 saniye içinde en fazla 5 IP adresini engelleyebilir (`len(recent_block_timestamps) >= 5`).
* 60 saniyede 5 engelleme sınırına ulaşıldığında, ağın kararlılığını korumak ve olası bir kural taşkınını önlemek için sonraki engelleme talepleri kod seviyesinde reddedilir.

### Kural 3: Geçersiz IP Formatı Doğrulaması
* **Kaynak:** [`agents/executor.py:203-209`](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/agents/executor.py#L203-L209)
* Standart IPv4 veya IPv6 adres formatına uymayan geçersiz metinler engelleme listesine yazılamaz.

### Kural 4: Meşru İzdiham (Flash Crowd) Koruması
* **Kaynak:** [`agents/verifier.py:220-255`](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/agents/verifier.py#L220-L255)
* Eğer tekil istemci sayısı 5 veya daha fazlaysa, hata oranı %5'in altındaysa, trafik yoğunsa (>= 20 req/s veya >= 60 istek) ve en aktif IP'nin trafik payı %35'in altındaysa (`top_share < 0.35`), trafik DoS değil meşru izdiham kabul edilir ve engelleme teklifi kesinlikle VETO edilir.

### Kural 5: Düşük Hacimli Trafikte DoS Engeli
* **Kaynak:** [`agents/verifier.py:258-278`](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/agents/verifier.py#L258-L278)
* İstek hızı saniyede 10 isteğin altındaysa ve penceredeki toplam istek 25'ten az ise DoS suçlaması kabul edilmez ve engelleme veto edilir.

---

## 4. Kendi Kendini İyileştirme (Failover ve Failback Mekanizması)

Ödeme altyapısında yüksek erişilebilirlik (kesintisiz hizmet) sağlamak amacıyla aktif-pasif sıcak yedek (**Warm Standby**) modeli kurulmuştur:

* **Kaynak Kodlar:** [`agents/executor.py:503-548`](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/agents/executor.py#L503-L548), [`services/order_service/main.py:29-55`](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/services/order_service/main.py#L29-L55)

```
[ Normal Akış ]
Müşteri ──► Nginx Gateway ──► order-service ──► payment-service (Ana Kasa)

[ Arıza Anında - Failover ]
1. payment-service 500 Hatası verir veya kilitlenir.
2. Executor sağlık kontrolünde arızayı tespit eder (is_healthy = False).
3. order-service'e talimat gönderilir: POST /admin/payment-target?target=backup
4. order-service rota değiştirir:
   Müşteri ──► Nginx Gateway ──► order-service ──► payment-backup (Sıcak Yedek)

[ İyileşme Anında - Failback ]
1. payment-service düzelir.
2. Executor arka arkaya 3 başarılı sağlık kontrolü sayar (sayac >= 3).
3. order-service'e talimat gönderilir: POST /admin/payment-target?target=primary
4. Trafik sessizce tekrar ana kasaya döndürülür.
```

### Karantina Yönetimi ve Süre Aşımı (TTL):
* Nginx üzerinde engellenen IP'lere varsayılan olarak 30 saniyelik karantina süresi (`DEFAULT_QUARANTINE_TTL = 30`) tanımlanır.
* `Executor.process_quarantines()` metodu her 3 saniyede bir süresi dolan IP'leri tespit eder, `blocklist.conf` dosyasından satırlarını siler ve Nginx'i yenileyerek affeder.
