# 🎓 Jüri Değerlendirme ve Canlı Sunum Kılavuzu (Demo Guide)

Bu kılavuz, bitirme projesi jüri sunumu ve tez savunması anında sistemi adım adım göstermek ve anlatmak için hazırlanmıştır.

---

## 🖥️ Sunum Öncesi Hazırlık (1 Dakikalık Kontrol)

1. **Docker Desktop:** Çalışır durumda olmalı (8 konteyner yeşil).
2. **Ollama:** Arka planda aktif olmalı (`ollama run llama3.2:3b` veya servis açık).
3. **Web Paneli:** Tarayıcınızda **`http://localhost:3000`** açık olmalı.

---

## 🎯 6 Adımlı Canlı Demo Senaryosu

Arayüzün sağ tarafında yer alan **"Jüri Sunum Kılavuzu"** panelindeki butonları sırayla kullanarak şu senaryoları sergileyebilirsiniz:

---

### Adım 1: DoS Saldırısı ve Dinamik Hat Engelleme
- **Yapılacak İşlem:** Panelden `1. DoS Saldırısı Başlat` butonuna tıklayın.
- **Sistemde Ne Oluyor?** `attacker-container` tek bir IP üzerinden saniyede 60 istek bombardımanı başlatır.
- **Ekranda Ne Görünecek?**
  1. Üstteki Trafik Dalgası (Sparkline) anında yukarı fırlar (60 req/s).
  2. Bir sonraki döngüde kart kırmızıya döner: `🚨 DOS TESPİT EDİLDİ`.
  3. **Yapay Zeka Teşhisi:** Qwen3 4B tekil IP'nin bant genişliğini tükettiğini açıklar.
  4. **Uygulayıcı:** `deny 172.18.0.8;` kuralını Nginx'e yazar ve 40 ms içinde reload eder.
  5. Trafik dalgası anında düşer çünkü Nginx saldırganı kapıda durdurmuştur.
- **Jüriye Söylenecek Cümle:**
  > *"Hocam, saldırgan saniyede 60 istek başlattı. Sistem 3 saniyelik pencerede durumu algıladı, yerel çalışan Qwen3 4B modeli tekil kaynaklı DoS teşhisini koydu ve Nginx dinamik blocklist kuralı ile saldırgan 45 milisaniyede izole edildi. Trafik dalgasının anında düştüğünü görebiliyoruz."*

---

### Adım 2: Brute-Force Şifre Kırma & Yapay Zeka Scratchpad Akıl Yürütmesi
- **Yapılacak İşlem:** Panelden `2. Brute-Force Saldırısı` butonuna tıklayın.
- **Sistemde Ne Oluyor?** Saldırgan sahte Chrome User-Agent ve değişken jitter ile `/auth/login` uç noktasına şifre kırma saldırısı yapar (%100 yetki hatası, HTTP 401).
- **Ekranda Ne Görünecek?**
  1. Hata oranı ve Yetki Hatası göstergeleri %100'e çıkar.
  2. Kart kırmızıya döner: `🚨 BRUTEFORCE TESPİT EDİLDİ`.
  3. **💭 Düşünce Akışı (Scratchpad):** Qwen3 4B modelinin kendi cümleleriyle yazdığı analist muhakemesi ekranda görünür:
     *"Trafikte 401 yetki hatalarının yüksek oranı ve tek IP yoğunluğu var. inspect_ip_payloads aracıyla yapılan incelemede parola deneme saldırısı doğrulandı..."*
  4. Guardrail hedef IP'nin kritik bir sistem parçası olmadığını onaylar ve Nginx engeller.
- **Jüriye Söylenecek Cümle:**
  > *"Hocam, burada klasik kurallar yerine modelin ReAct adımlarını ve düşünce sürecini (Scratchpad) görüyorsunuz. Qwen3 4B, 401 yetki hatalarını ve hedef URL'yi inceleyerek bunun bir şifre kırma saldırısı olduğunu kendi cümleleriyle gerekçelendirip karara vardı."*

---

### Adım 3: Flash Crowd (Meşru İzdiham) - Yanlış Alarm Testi
- **Yapılacak İşlem:** Panelden `3. Flash Crowd (Meşru İzdiham)` butonuna tıklayın.
- **Sistemde Ne Oluyor?** Çok sayıda farklı IP'den (örneğin indirim anı gibi) sisteme yoğun meşru trafik akar (hata oranı %0).
- **Ekranda Ne Görünecek?**
  1. İstek hızı yükselir ancak hata oranı %0 kalır.
  2. Döngü kartı **yeşil** kalır: `✅ GÜVENLİ TRAFİK / FLASH_CROWD`.
  3. **Yapay Zeka Teşhisi:** Güvenlik Müfettişi (LLM 2) yüksek trafiğe rağmen hata olmadığını, kullanıcıların meşru olduğunu belirterek engellemeyi VETO eder.
  4. **Engellenen IP Sayısı: 0.** Masum kullanıcılar kesintiye uğramaz.
- **Jüriye Söylenecek Cümle:**
  > *"Geleneksel eşik tabanlı IDS'ler yoğun meşru trafiği DoS sanıp kullanıcıları engeller (False Positive). Bizim Güvenlik Müfettişi ajanımız ise hata oranının sıfır olduğunu ve isteklerin meşru müşterilerden geldiğini görerek sistemi kilitlemedi; sıfır engelleme ile yanlış alarmı önledi."*

---

### Adım 4: Endpoint Tarama (OWASP Dizin Keşfi / Fuzzing)
- **Yapılacak İşlem:** Panelden `4. OWASP Dizin Keşfi` butonuna tıklayın.
- **Sistemde Ne Oluyor?** Saldırgan Gobuster sözlüğü ile `/admin`, `/.env`, `/backup.sql`, `/.git` gibi var olmayan uç noktaları tarar (HTTP 404).
- **Ekranda Ne Görünecek?**
  1. `SCANNING` teşhisi konulur, tarayıcı IP izole edilir.

---

### Adım 5: Zararlı Yazılım / Enfekte Host Davranışı (Beaconing & Exfiltration)
- **Yapılacak İşlem:** Panelden `5. Enfekte Host (Beaconing & Exfiltration)` butonuna tıklayın.
- **Sistemde Ne Oluyor?** Enfekte bir istemci; (1) 0.75s sabit aralıklarla düşük varyanslı C2 komuta kontrol yoklaması (beaconing), (2) `/orders/export` üzerinden anormal büyük yanıt gövdeleriyle (~40 KB) veri sızdırma, (3) İç mikroservis alanlarına yanal hareket taraması yapar.
- **Ekranda Ne Görünecek?**
  1. Döngü kartı **mor/eflatun** renge döner: `🚨 MALWARE TESPİT EDİLDİ`.
  2. **Yapay Zeka Teşhisi & Araçları:** Analist `check_beaconing`, `check_data_volume` ve `check_lateral_movement` araçlarını çağırır; C2 periyodisite skorunun %100 ve veri aktarımının taban çizgisinin onlarca katı olduğunu saptar.
  3. **Güvenlik Müfettişi:** Hedefin Locust veya sağlık izleme olmadığını doğrular, allowlist kontrolünü yapar ve izolasyon/engelleme eylemini onaylar.
- **Jüriye Söylenecek Cümle:**
  > *"Hocam, burada sistemimizin ağ tabanlı anomali tespit gücünü görüyoruz. Sistemimiz dosya/ikili tarayıcısı veya host antivirüsü değildir; ağ düzeyinde Nginx telemetrisi üzerinden enfekte bir ana makinenin sergilediği düşük varyanslı C2 beaconing periyodunu (CV < %25) ve taban çizgisinin onlarca katı büyüklükteki veri sızdırma girişimini (`/orders/export`) tespit eder. Meşru Locust yük testi veya sağlık izlemesiyle karıştırmaz (False-Positive korumalıdır) ve hedefi ağ seviyesinde izole eder."*

---

### Adım 6: Ödeme Çökmesi & Kendi Kendini İyileştirme (Self-Healing)
- **Yapılacak İşlem:** `Ödemeyi Çökert` butonuna tıklayın.
- **Sistemde Ne Oluyor?** `payment-service` konteynerine yapay 500 hatası enjekte edilir.
- **Ekranda Ne Görünecek?**
  1. Canlı Mikroservis Ağ Topolojisinde `payment-service` kırmızıya dönüp `ÇÖKTÜ` yazar.
  2. Yanındaki `payment-backup` (Yedek) servisi sarı renkle yanıp söner: `TRAFİK DEVREDE!`.
  3. Üstteki durum bandı kehribar renge döner: `⚡ Kendi Kendini İyileştirme Devrede`.
  4. Sipariş servisi tüm siparişleri kesintisiz olarak yedek servise aktarır (Müşteri hiçbir hata almaz).
  5. `Ödemeyi İyileştir` butonuna basıldığında sistem ana servisin iyileştiğini algılayıp trafiği geri alır.
- **Jüriye Söylenecek Cümle:**
  > *"Hocam, burada IBM MAPE-K mimarisinin 'kendi kendini iyileştirme' özelliğini görüyoruz. Ödeme servisi çöktüğünde sipariş servisi anında Warm Standby olan yedek servise aktarıldı ve müşteriler sipariş vermeye kesintisiz devam etti."*

---

## ❓ Olası Jüri Soruları ve Savunma Cevapları

**S1: Neden Isolation Forest gibi geleneksel makine öğrenmesi yerine LLM ajanları kullandınız?**
> *Cevap:* Isolation Forest bir trafiğin anomali olduğunu söyleyebilir ama anomalinin 'neden' kaynaklandığını açıklayamaz ve Flash Crowd ile DDoS arasındaki semantik farkı ayırt edemez. LLM ajanları durumun kök nedenini analiz eder, insan analist gibi Scratchpad üretir ve açıklanabilir (explainable) güvenlik kararları verir.

**S2: Docker zaten `restart: always` ile konteyneri yeniden başlatmıyor mu? Ajanın farkı ne?**
> *Cevap:* Docker sadece süreç çöktüğünde (process exit) yeniden başlatır. Servis ayakta olup 500 hatası veriyorsa veya sonsuz döngüde kilitlendiyse Docker bunu anlayamaz. Bizim ajanımız mikroservislerin `/health` uç noktalarını sürekli yoklar; servis ayakta olsa bile sağlıksız çalıştığında yedek servise yük aktarır ve servisi kontrollü olarak yeniden başlatır.

**S3: Qwen3 4B modeli sisteme halüsinasyon gördürüp Nginx'i veya Gateway'i engelleyemez mi?**
> *Cevap:* Kesinlikle engelleyemez çünkü sistemde **Allowlist Guardrails** katmanı bulunmaktadır. Ajan Nginx'i veya mikroservisleri engellemeye kalksa dahi hem Güvenlik Müfettişi hem de Uygulayıcı bu eylemi kod düzeyinde anında veto eder.

**S4: Sistem zararlı yazılımı (malware) nasıl tespit ediyor? Antivirüs ya da EDR mi kurdunuz?**
> *Cevap:* Kesinlikle hayır; sistem bir uç nokta antivirüsü (EDR) veya ikili dosya tarayıcısı değildir. Sistem, ağ seviyesinde (Nginx Gateway logları ve telemetri tamponu üzerinden) enfekte bir ana makinenin sergilediği karakteristik ağ davranış anomalilerini tespit eder: Düşük jitter'lı periyodik C2 beaconing (zaman aralığı varyansı CV < 0.25), normalin onlarca katı büyüklükte veri sızdırma (exfiltration) ve iç servis alanlarına yanal hareket. Meşru izleme araçları ve Locust yük testleri false-positive korumasıyla güvenli tutulur.
