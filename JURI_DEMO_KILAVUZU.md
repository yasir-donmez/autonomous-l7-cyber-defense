# 🎓 Jüri Değerlendirme ve Canlı Sunum Kılavuzu (Demo Guide)

Bu kılavuz, bitirme projesi jüri sunumu ve tez savunması anında sistemi adım adım göstermek ve anlatmak için hazırlanmıştır.

---

## 🖥️ Sunum Öncesi Hazırlık (1 Dakikalık Kontrol)

1. **Docker Desktop:** Çalışır durumda olmalı (8 konteyner yeşil).
2. **Ollama:** Arka planda aktif olmalı (`ollama run llama3.2:3b` veya servis açık).
3. **Web Paneli:** Tarayıcınızda **`http://localhost:3000`** açık olmalı.

---

## 🎯 5 Adımlı Canlı Demo Senaryosu

Arayüzün sağ tarafında yer alan **"Jüri Sunum Kılavuzu"** panelindeki butonları sırayla kullanarak şu senaryoları sergileyebilirsiniz:

---

### Adım 1: DoS Saldırısı ve Dinamik Hat Engelleme
- **Yapılacak İşlem:** Panelden `1. DoS Saldırısı Başlat` butonuna tıklayın.
- **Sistemde Ne Oluyor?** `attacker-container` tek bir IP üzerinden saniyede 60 istek bombardımanı başlatır.
- **Ekranda Ne Görünecek?**
  1. Üstteki Trafik Dalgası (Sparkline) anında yukarı fırlar (60 req/s).
  2. Bir sonraki döngüde kart kırmızıya döner: `🚨 DOS TESPİT EDİLDİ`.
  3. **Yapay Zeka Teşhisi:** Llama 3.2 3B tekil IP'nin bant genişliğini tükettiğini açıklar.
  4. **Uygulayıcı:** `deny 172.18.0.8;` kuralını Nginx'e yazar ve 40 ms içinde reload eder.
  5. Trafik dalgası anında düşer çünkü Nginx saldırganı kapıda durdurmuştur.
- **Jüriye Söylenecek Cümle:**
  > *"Hocam, saldırgan saniyede 60 istek başlattı. Sistem 3 saniyelik pencerede durumu algıladı, Llama 3.2 modeli tekil kaynaklı DoS teşhisini koydu ve Nginx dinamik blocklist kuralı ile saldırgan 45 milisaniyede izole edildi. Trafik dalgasının anında düştüğünü görebiliyoruz."*

---

### Adım 2: Brute-Force Şifre Kırma & Yapay Zeka Scratchpad Akıl Yürütmesi
- **Yapılacak İşlem:** Panelden `2. Brute-Force Saldırısı` butonuna tıklayın.
- **Sistemde Ne Oluyor?** Saldırgan `/auth/login` uç noktasına ardı ardına yanlış parolalarla istek atar (%100 yetki hatası, HTTP 401).
- **Ekranda Ne Görünecek?**
  1. Hata oranı ve Yetki Hatası göstergeleri %100'e çıkar.
  2. Kart kırmızıya döner: `🚨 BRUTEFORCE TESPİT EDİLDİ`.
  3. **💭 Düşünce Akışı (Scratchpad):** Llama 3.2 modelinin kendi cümleleriyle yazdığı analist muhakemesi ekranda görünür:
     *"Trafikte 401 yetki hatalarının yüksek oranı ve tek IP yoğunluğu var. Bu durum kaba kuvvet şifre denemesi girişimine işaret ediyor..."*
  4. Guardrail hedef IP'nin kritik bir sistem parçası olmadığını onaylar ve Nginx engeller.
- **Jüriye Söylenecek Cümle:**
  > *"Hocam, burada klasik kurallar yerine modelin düşünce sürecini (Scratchpad) görüyorsunuz. Llama 3.2, 401 yetki hatalarını ve hedef URL'yi inceleyerek bunun bir şifre kırma saldırısı olduğunu kendi cümleleriyle gerekçelendirip karara vardı."*

---

### Adım 3: Flash Crowd (Meşru İzdiham) - Yanlış Alarm Testi
- **Yapılacak İşlem:** Panelden `3. Flash Crowd (Meşru İzdiham)` butonuna tıklayın.
- **Sistemde Ne Oluyor?** Çok sayıda farklı IP'den (örneğin indirim anı gibi) sisteme yoğun meşru trafik akar (hata oranı %0).
- **Ekranda Ne Görünecek?**
  1. İstek hızı yükselir ancak hata oranı %0 kalır.
  2. Döngü kartı **yeşil** kalır: `✅ GÜVENLİ TRAFİK / FLASH_CROWD`.
  3. **Yapay Zeka Teşhisi:** Model yüksek trafiğe rağmen hata olmadığını, kullanıcıların meşru olduğunu belirterek engelleme önermez.
  4. **Engellenen IP Sayısı: 0.** Masum kullanıcılar kesintiye uğramaz.
- **Jüriye Söylenecek Cümle:**
  > *"Geleneksel eşik tabanlı IDS'ler yoğun meşru trafiği DDoS sanıp kullanıcıları engeller (False Positive). Bizim LLM ajanımız ise hata oranının sıfır olduğunu ve isteklerin meşru olduğunu görerek sistemi kilitlemedi; sıfır engelleme ile yanlış alarmı önledi."*

---

### Adım 4: Endpoint Tarama (Path Scanning)
- **Yapılacak İşlem:** Panelden `4. Endpoint Tarama` butonuna tıklayın.
- **Sistemde Ne Oluyor?** Saldırgan `/admin`, `/.env`, `/backup.sql` gibi var olmayan uç noktaları tarar (HTTP 404).
- **Ekranda Ne Görünecek?**
  1. `SCANNING` teşhisi konulur, tarayıcı IP izole edilir.

---

### Adım 5: Ödeme Çökmesi & Kendi Kendini İyileştirme (Self-Healing)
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

**S3: Llama 3.2 3B modeli sisteme halüsinasyon gördürüp Nginx'i veya Gateway'i engelleyemez mi?**
> *Cevap:* Kesinlikle engelleyemez çünkü sistemde **Allowlist Guardrails** katmanı bulunmaktadır. Ajan Nginx'i veya mikroservisleri engellemeye kalksa dahi Müdahale Ajanı bu eylemi 1 milisaniyede veto eder.
