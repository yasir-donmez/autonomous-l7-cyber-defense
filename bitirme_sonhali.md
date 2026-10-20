# Otonom Mikroservis Tehdit Tespiti ve Kendi Kendini İyileştiren Ağ Savunma Sistemi
## Proje Planı (Ajan Tabanlı Mimari)

> *Not: Bu belgedeki süre ve oran değerleri birer hedeftir; dönem sonu raporuna ve sunuma yalnızca deneysel olarak ölçülen değerler yazılacaktır.*

---

## 1. Proje Özeti

| Parametre | Açıklama |
| :--- | :--- |
| **Başlık** | Otonom Mikroservis Tehdit Tespiti ve Kendi Kendini İyileştiren Ağ Savunma Sistemi |
| **Kurum / Bölüm** | Fırat Üniversitesi, Teknoloji Fakültesi, Yazılım Mühendisliği |
| **Ekip / Süre** | Tek kişi, 12 hafta |
| **Ortam** | Tek dizüstü bilgisayar, Docker Desktop |
| **Tür** | Kavram kanıtı (PoC): Konteynerli laboratuvar ağında kapalı döngü otonom savunma |
| **Çerçeve** | Üç Ajan (Gözlem, Teşhis, Müdahale) + MAPE-K Referans Modeli |
| **Yaklaşım** | **Tamamen Ajan Tabanlı (LLM Destekli):** Gözlem ajanı trafik özetlerini çıkarır; Teşhis ajanı LLM akıl yürütmesi ve araçlarla tehdit analizini gerçekleştirir; Müdahale ajanı otonom savunma ve iyileştirme adımlarını planlar; Uygulayıcı bileşen güvenlik filtreleriyle eylemleri icra eder |
| **Temel Katkı** | Klasik kural/model eğitimine ihtiyaç duymadan, çok adımlı LLM akıl yürütmesi ve araç kullanımı (function calling) ile mikroservis tehdit tespiti, otonom müdahale ve kendi kendini iyileştirme süreçlerini tek kapalı döngüde birleştirmek; performans, süre ve doğruluk metriklerini deneysel olarak ölçmek |

---

## 2. Kapsam

### 2.1 Yapılacaklar (Kesin)

| Alan | Kapsam |
| :--- | :--- |
| **Ortam** | Docker Compose ağı: nginx gateway, 3 mikroservis (Auth, Sipariş, Ödeme), yedek servis (Warm Standby), meşru trafik kaynakları, saldırgan konteynerler |
| **Saldırılar ve Senaryolar** | DoS, çok kaynaklı DDoS, brute-force (yetkisiz erişim denemesi), endpoint tarama ve **flash crowd** (meşru yoğunluk, yanlış alarm testi) |
| **Gözlem Ajanı** | Gateway log'larından HTTP düzeyinde pencere toplamı ve IP başına özet metrik çıkarımı (istek hızı, hata oranları, tekil endpoint'ler vb.) |
| **Teşhis Ajanı** | Tamamen LLM tabanlı akıl yürütme; periyodik özetleri ve olay geçmişini araçlar (function calling) yardımıyla sorgulama, tehdit türünü teşhis etme ve gerekçeli JSON raporu üretme |
| **Müdahale Ajanı** | LLM destekli eylem seçimi (izle, hız sınırı, gateway'de IP engelleme, konteyner izolasyonu, servis yeniden başlatma, yedeğe geçiş) ve kod düzeyinde guardrail denetimi |
| **Kendi Kendini İyileştirme** | Periyodik sağlık kontrolü (`/health`), çöken veya kilitlenen servisin otomatik yeniden başlatılması, yedek servise yönlendirme ve geri dönüş |
| **Panel** | Next.js tabanlı web arayüzü: Canlı topoloji (React Flow), anlık trafik grafikleri, olay akışı, ajan düşünce akışı (scratchpad) ve teşhis raporları |
| **LLM Altyapısı** | Yerel Ollama (ana; Llama 3.2 / Qwen 2.5) ve ücretsiz bulut API'si (karşılaştırma/yedek) |
| **Ölçüm ve Raporlama** | Tespit süresi (TTD), müdahale süresi (TTM), karar doğruluğu, yanlış alarm oranı, hizmet sürekliliği ve sistem kaynak maliyetleri |

### 2.2 Şartlı Konular (Denenecek)

| Konu | Karar Kuralı |
| :--- | :--- |
| **Paket Düzeyi İzleme (Scapy)** | Gateway ile aynı ağ alanında küçük bir sensör prototiplenecektir (SYN bayrak oranı vb.). Çalışırsa ek özellik olarak dahil edilecek, aksi halde "gelecek çalışma" olarak raporlanacaktır. |
| **CIC-IDS2017 ile Çevrimdışı Değerlendirme** | Akış (flow) düzeyindeki verinin HTTP pencere özetlerine dönüştürülmesi ilk 2 haftada denenecektir; sorunsuz aktarılabilirse kıyaslama olarak eklenecek, aksi halde kapsam dışı tutulacaktır. |

### 2.3 Kapsam Dışı (Gerekçeli)

| Konu | Gerekçe |
| :--- | :--- |
| Kubernetes, çok makineli dağıtık ortam | Çalışma tek makinede kavram kanıtı (PoC) olarak kurgulanmıştır. |
| LLM ince ayarı (fine-tuning), RAG, vektör veritabanı | Ajanlar hazır modeller, hedef odaklı prompt mühendisliği ve fonksiyon çağırma (tools) ile çalıştırılacaktır. |
| Klasik ML / Derin Öğrenme modelleri (Isolation Forest, LSTM) | Proje odağı tamamen LLM tabanlı çoklu ajan mimarisi ve otonom akıl yürütme yetenekleridir. |
| Gerçek veri sızıntısı ve L3/L4 ağ saldırıları | Odak noktası uygulama (HTTP) düzeyi güvenlik olaylarıdır. |
| Servisler arası Zero-Trust / mTLS | Projenin odak noktası dış tehdit tespiti ve otonom savunmadır. |

### 2.4 İlk Sunumla Uyum

| İlk Sunumdaki Vaat | Proje Planındaki Karşılığı |
| :--- | :--- |
| Üç ajan: Gözlem, Teşhis, Müdahale | Birebir korunmuş; Teşhis ve Müdahale süreçleri modern LLM ajanları olarak yapılandırılmıştır. |
| Ağ paketleri ve socket dinleme | HTTP log tabanlı mimari çekirdek yapılmış; paket düzeyi izleme şartlı kapsama alınmıştır. |
| ML + dinamik karar eşikleri | Model eğitimi gerektirmeyen, doğrudan durum analizi yapabilen LLM tabanlı akıl yürütme ve teşhis mekanizmasına dönüştürülmüştür. |
| Güvenlik duvarı kuralı, izolasyon, süreklilik | Gateway IP engelleme listesi, konteyner izolasyonu, servis yeniden başlatma ve yedek servise geçiş tasarlanmıştır. |
| DDoS, yetkisiz erişim, anomali trafiği | DoS/DDoS, brute-force, tarama ve flash crowd senaryoları kapsama alınmıştır. |
| Canlı demo, Next.js arayüz | Aynı şekilde korunmuştur. |
| Ekip / Dağıtık yapı | Tek kişilik bitirme projesi; tek host laboratuvar ortamı. |

---

## 3. Mimari ve Çalışma Mantığı

```mermaid
graph TB
    subgraph Hedef["1. Hedef Ağ (Docker: app-net)"]
        GW["nginx Gateway<br>JSON log, Dinamik IP engelleme"]
        Auth["Auth Servisi"]
        Order["Sipariş Servisi"]
        Pay["Ödeme Servisi"]
        PayB["Ödeme Yedek Servisi (Standby)"]
        GW --> Auth
        GW --> Order
        Order --> Pay
        Order -.-> PayB
    end

    subgraph Trafik["2. Trafik Kaynakları (app-net içinde)"]
        Normal["Meşru Trafik<br>Locust, çoklu konteyner"]
        Atk["attacker konteynerleri<br>DoS, DDoS, brute-force, tarama"]
    end

    subgraph Ajanlar["3. Savunma Ajanları (FastAPI)"]
        Gozlem["Gözlem Ajanı<br>Trafik özetleme, metrik vektörü"]
        Teshis["Teşhis Ajanı (LLM)<br>Akıl yürütme, araç kullanımı, anomali/saldırı teşhisi"]
        Mudahale["Müdahale Ajanı (LLM)<br>Savunma ve iyileştirme planlama"]
        Exec["Uygulayıcı (Kod)<br>Guardrail denetimi, Docker SDK & Gateway icrası"]
        Scratch["Ortak Olay Günlüğü & Hafıza"]
        Gozlem --> Teshis --> Mudahale --> Exec
        Teshis -.-> Scratch
        Mudahale -.-> Scratch
    end

    LLM["LLM Altyapısı<br>Yerel Ollama veya Bulut API"]
    Dash["4. Web Panel (Next.js)<br>Topoloji, trafik grafiği, ajan düşünce akışı, rapor"]

    Normal --> GW
    Atk -.-> GW
    GW -.->|erişim log'ları| Gozlem
    Exec ==>|izolasyon, engelleme| Atk
    Exec -.->|sağlık denetimi, yeniden başlatma, yedek geçiş| Hedef
    Teshis <--> LLM
    Mudahale <--> LLM
    Scratch --> Dash
    Gozlem -.-> Dash
    Exec -.-> Dash
```

**Ajan Rolleri ve MAPE-K Eşleşmesi**

| Ajan | Tür | Girdi | Karar / Çıktı | MAPE-K Karşılığı |
| :--- | :--- | :--- | :--- | :--- |
| **Gözlem Ajanı** | Deterministik (Kod) | Gateway erişim log'ları | Zaman pencereli trafik özetleri (toplam ve IP bazlı) | **Monitor** |
| **Teşhis Ajanı** | LLM + Araçlar | Trafik özetleri, olay geçmişi | Tehdit türü, saldırgan IP'ler, meşru/saldırı ayrımı, gerekçe | **Analyze** |
| **Müdahale Ajanı** | LLM Destekli | Teşhis raporu, servis sağlık durumu | Savunma ve iyileştirme eylem planı (hız sınırı, IP engelleme, izolasyon, yedeğe geçiş) | **Plan** |
| **Uygulayıcı** | Deterministik (Kod) | Ajan eylem önerisi | Guardrail kontrolleri sonrası sistem düzeyinde icra | **Execute** |
| **Ortak Hafıza** | Veritabanı / Log | Tüm tespit, karar ve eylemler | Olay yaşam döngüsü ve scratchpad geçmişi | **Knowledge** |

**Uçtan Uca Savunma Akışı:**
1. **İzleme:** Gözlem Ajanı gateway log'larını sürekli okur; her zaman penceresinde (örn. 3 saniye) genel metrikleri ve IP bazlı istatistikleri özetler.
2. **Teşhis:** Teşhis Ajanı (LLM), bu özet verileri değerlendirir. Gerektiğinde sağlanan araçları (`top_sources`, `endpoint_distribution`, `get_recent_events`) çağırarak veriyi derinlemesine inceler: "Trafik sıradan bir yoğunluk mu (flash crowd), yoksa DoS/brute-force saldırısı mı?". Sonuçta gerekçeli bir Teşhis Raporu (JSON) üretir.
3. **Planlama:** Müdahale Ajanı (LLM), teşhis raporunu alarak duruma en uygun eylemi seçer (şüpheli durumlarda `rate_limit`, kesin saldırıda `block_at_gateway` veya `isolate`, servis çökmesinde `restart_service` veya `switch_to_backup`).
4. **Denetim ve İcra:** Uygulayıcı bileşen, LLM çıktısını katı kurallardan (allowlist, şema denetimi) geçirir; onaylanan eylemi Docker SDK ve Nginx üzerinden uygular.
5. **İyileşme ve Doğrulama:** Gözlem Ajanı trafiğin normale dönüp dönmediğini izler; karantina süresi sonunda veya saldırı bittiğinde kaynaklar serbest bırakılır. Tüm adımlar web panelinde anlık olarak görselleştirilir.

---

## 4. Ajan Detayları ve Güvenlik Mekanizmaları

### 4.1 Gözlem Ajanı (Trafik Özetleme)
Gateway log'ları periyodik zaman pencerelerine bölünerek iki düzeyde metrik çıkarılır:
- **Genel Pencere Özellikleri:** Toplam istek hızı (`req_per_sec`), tekil IP sayısı (`unique_ips`), tepe istek hızı (`max_req_per_ip`), genel hata oranı (`error_rate`), yetki hatası oranı (`auth_fail_rate`), tekil endpoint sayısı (`unique_endpoints`).
- **IP Başına Özellikler:** Her IP için istek sayısı (`req_count_ip`), başarısız yetki denemesi (`auth_fail_ip`), gezilen farklı endpoint sayısı (`unique_endpoints_ip`), hata oranı (`error_rate_ip`).

*Bu ayrım, Teşhis Ajanı'nın hem genel ağ tablosunu görmesini hem de düşük hızlı brute-force veya çok kaynaklı DDoS saldırılarındaki spesifik saldırganları tek tek ayırt etmesini sağlar.*

### 4.2 Teşhis Ajanı (LLM Akıl Yürütme ve Teşhis)
Teşhis Ajanı, özet metrikleri sistem istemi (prompt) ve araçlar aracılığıyla değerlendiren bir LLM ajanıdır.
- **Kullandığı Araçlar:**
  - `get_window_stats()`: Son pencerelerin özet istatistiklerini getirir.
  - `top_sources()`: En çok istek yapan IP'leri ve konteyner bilgilerini listeler.
  - `endpoint_distribution()`: İsteklerin hangi URL'lere yoğunlaştığını gösterir.
  - `get_recent_events()`: Geçmiş olayları ve alınan aksiyonları getirir.
- **Flash Crowd Ayrımı:** Çok sayıda farklı meşru IP'den gelen başarılı (200 OK) ve dengeli istek artışlarını "flash crowd" olarak tanımlayarak yanlış alarmları ve haksız IP engellemelerini engeller.
- **Çıktı Biçimi:** Katı JSON formatında; tespit edilen tehdit türü, saldırgan IP listesi, güven skoru ve Türkçe gerekçe.

### 4.3 Müdahale Ajanı ve Güvenlik Sınırları (Guardrails)
- **Eylem Kümesi:** `observe`, `rate_limit`, `block_at_gateway`, `isolate`, `release`, `restart_service`, `switch_to_backup`, `switch_back`.
- **Zorunlu Guardrail Kuralları (Kod Düzeyinde Sabit):**
  1. *Allowlist Koruması:* Nginx gateway, kritik mikroservisler, panel ve ajan konteynerleri asla engellenemez veya izole edilemez.
  2. *Şema ve Tip Doğrulaması:* LLM yanıtı katı Pydantic şemasıyla doğrulanır; geçersiz formatlar doğrudan reddedilir.
  3. *Karantina ve Otomatik Geri Alma:* Müdahaleler belirli bir zaman aşımına (TTL) bağlıdır; süre dolduğunda kısıtlama otonom olarak kaldırılır.
  4. *Prompt Injection Koruması:* LLM'e ham HTTP başlıkları (User-Agent, ham gövde) iletilmez; yalnızca temizlenmiş sayısal özetler ve filtrelenmiş endpoint bilgileri verilir.

### 4.4 Kendi Kendini İyileştirme (Self-Healing)
- **Sağlık Denetimi:** Servislerin çalışma durumu periyodik HTTP sağlık kontrolleri (`/health`) ile izlenir.
- **Akıllı Yeniden Başlatma:** Docker restart policy yalnızca çöken süreçleri yakalayabilirken; sistemimiz servis süreci ayakta görünse dahi kilitlenme, aşırı yanıt gecikmesi veya sürekli 5xx hatalarında servisi yeniden başlatır.
- **Yedek Servise Geçiş (Warm Standby):** Sipariş servisi, Ödeme servisi hedefini paylaşımlı bir konfigürasyondan okur. Ana servis sağlıksız olduğunda trafik otonom olarak hazır bekleyen yedek servise aktarılır; ana servis ardışık sağlık kontrollerini geçince trafik geri yönlendirilir.

### 4.5 Olay Yaşam Döngüsü

```mermaid
stateDiagram-v2
    [*] --> Incelemede: "Gözlem verisi Teşhis Ajanına iletildi"
    Incelemede --> Guvenli: "LLM: Normal trafik veya Flash Crowd"
    Incelemede --> MudahalePlani: "LLM: Tehdit tespit edildi (DoS/Brute-force vb.)"
    Guvenli --> [*]: "Olay kaydedildi ve kapatıldı"
    MudahalePlani --> EylemUygulandi: "Guardrail onayladı, Uygulayıcı icra etti"
    EylemUygulandi --> Karantinada: "Kaynak engellendi / izole edildi"
    Karantinada --> NormaleDonus: "Karantina süresi bitti / Saldırı kesildi"
    NormaleDonus --> [*]: "Kaynak serbest bırakıldı, olay kapandı"
    Karantinada --> MudahalePlani: "Saldırı nüksetti (süre artırılarak devam)"
```

---

## 5. Veri Üretimi ve Deney Planı

### 5.1 Veri ve Senaryo Üretimi
- **Meşru Trafik:** Locust ile farklı kullanıcı davranışları simüle edilerek çoklu konteyner üzerinden sürekli meşru trafik üretilir.
- **Saldırı Senaryoları:** İzole `attacker` konteynerlerinden DoS, çok kaynaklı DDoS, brute-force (kimlik doğrulama zorlama) ve endpoint tarama saldırıları koşturulur.
- **Flash Crowd Senaryosu:** Meşru kullanıcıların sisteme ani ve kitlesel yük bindirdiği durumlar simüle edilir.
- Tüm testler çalıştırma (run) bazında kaydedilir ve en az 10 tekrarlı test serileriyle doğrulanır.

### 5.2 Değerlendirme Metrikleri
- **Teşhis Başarısı:** Precision, Recall, F1-Score, Yanlış Alarm Oranı (FPR - False Positive Rate).
- **Zaman ve Hız:** Tespit Süresi (TTD - Time to Detect), Müdahale Süresi (TTM - Time to Mitigate), LLM Akıl Yürütme ve Karar Süresi.
- **Hizmet Sürekliliği:** Yanlış müdahale süresi (meşru kaynağa uygulanan hatalı kısıtlamanın geri alınmasına kadar geçen süre), saldırı anındaki meşru istek başarı oranı.
- **Sistem Maliyeti:** Karar tutarlılığı, geçerli JSON üretim oranı, CPU/RAM/VRAM kullanımı ve gateway yanıt gecikmesi (p50, p95, p99).

### 5.3 Deneyler

| No | Deney Adı | Amaç ve Kapsam |
| :--- | :--- | :--- |
| **E1** | LLM Model Karşılaştırması | Farklı açık kaynak yerel modeller (Llama 3.2 3B, Qwen 2.5 7B vb.) ve bulut modellerin teşhis doğruluğu, geçerli JSON oranı ve yanıt sürelerinin kıyaslanması |
| **E2** | Saldırı Türüne Göre Hız | DoS, DDoS, brute-force ve tarama senaryolarında TTD ve TTM sürelerinin ölçülmesi |
| **E3** | Flash Crowd & Yanlış Alarm | Ani meşru yük altında sistemin davranışı; saldırı ile meşru trafiği ayırt etme başarısı ve yanlış müdahale oranlarının ölçülmesi |
| **E4** | Savunma ve Sistem Maliyeti | Savunma ajanları devredeyken ve devredışıyken kaynak tüketimi (CPU, RAM, VRAM) ve ağ gecikme farklarının analizi |
| **E5** | Akıl Yürütme ve Araç Kullanımı | Tek adımlı doğrudan karar verme ile araç (function calling) kullanarak çok adımlı analiz yapmanın teşhis doğruluğuna etkisi |
| **E6** | Prompt Injection Dayanıklılığı | Filtreleme açık ve kapalıyken saldırgan kontrollü verilerin ajan kararlarını manipüle etme riskinin deneysel testi |
| **E7** | Arıza Simülasyonu ve İyileşme | Süreç çökmesi ve askıda kalma durumlarında tespit, yedeğe geçiş ve otomatik kurtarma sürelerinin ölçülmesi |
| **E8** | (Şartlı) Paket Sensörü Etkisi | Scapy tabanlı paket düzeyi sensörün tespit hızına ve CPU maliyetine katkısının incelenmesi |

---

## 6. Tehdit Modeli ve Geçerlilik Sınırları

| Alan | Yaklaşım ve Sınırlar |
| :--- | :--- |
| **Savunulan Olaylar** | Uygulama (HTTP) düzeyinde DoS, DDoS, brute-force, endpoint tarama ve mikroservis arızaları. |
| **Saldırı Ortamı** | Testler laboratuvar ortamında, Docker ağı içindeki izole saldırgan konteynerleri üzerinden gerçekleştirilir. |
| **LLM Yanılma Riski** | LLM'in üretebileceği halüsinasyon veya hatalı kararlar; kod düzeyindeki katı şema kontrolü, allowlist ve zaman aşımı mekanizmalarıyla sınırlandırılmıştır. |
| **Prompt Injection** | Ham istem ve başlıklar doğrudan LLM'e verilmez; yalnızca sayısal ve filtrelenmiş veriler iletilir (E6 ile doğrulanacaktır). |
| **Genellenebilirlik** | Çalışma tek bilgisayarda kavram kanıtı (PoC) niteliğindedir; gerçek dünya internet gecikmesi ve devasa botnet dinamikleri kapsam dışıdır. |

---

## 7. Canlı Demo Akışı

Jüri ve danışman sunumunda 3-4 dakikalık canlı demonstrasyon icra edilecektir:
1. **Normal Durum:** Web panelinde canlı mikroservis topolojisinin, normal kullanıcı trafiğinin ve ajanların hazır durumunun gösterilmesi.
2. **Saldırı ve Otonom Teşhis:** DoS/Brute-force saldırısının başlatılması; Teşhis Ajanı'nın araçlarla inceleme yapması, Müdahale Ajanı'nın gateway kuralı üreterek IP'yi engellemesi ve trafiğin normale dönüşü.
3. **Flash Crowd Senaryosu:** Ani meşru yük artışında Teşhis Ajanı'nın durumu flash crowd olarak belirlemesi ve yanlış engelleme yapmaması.
4. **Arıza ve İyileşme:** Mikroservise hata enjekte edilmesi, sistemin sağlıksız durumu fark edip trafiği yedek servise aktarması ve ana servisi yeniden başlatması.

---

## 8. 12 Haftalık Çalışma Takvimi

| Hafta | Yapılacak Çalışmalar | Çıktı |
| :--- | :--- | :--- |
| **1** | Docker ortamı, Python ve Ollama kurulumu; LLM mini testi; danışman bilgilendirmesi | Çalışır altyapı, seçilen yerel model |
| **2** | Compose ağı (gateway, 3 servis, yedek servis), Locust meşru trafik ve saldırgan konteynerleri | Trafik simülasyon ağı |
| **3** | Gözlem Ajanı (log okuma, pencereleme, özet çıkarma), otomatik senaryo çalıştırıcı | Veri hattı ve test otomasyonu |
| **4** | Teşhis Ajanı (sistem prompt'ları, araç tanımları, JSON çıktı formatı) ve **E1 deneyi** | Çalışır Teşhis Ajanı ve model kıyaslaması |
| **5** | Müdahale Ajanı ve Uygulayıcı (engelleme/izolasyon, guardrail filtreleri) ve **E2 deneyi** | Uçtan uca otonom savunma döngüsü |
| **6** | Flash crowd senaryosu ve Teşhis Ajanı optimizasyonları; **E3 ve E6 deneyleri** | Yanlış alarmı önleyen teşhis yapısı |
| **7** | Kendi kendini iyileştirme (sağlık kontrolü, yedeğe geçiş) mekanizmaları ve **E7 deneyi** | Kendi kendini iyileştiren sistem |
| **8** | Yönetim Paneli v1: Canlı topoloji, trafik grafikleri ve olay akışı | Görsel izleme arayüzü |
| **9** | Yönetim Paneli v2: Ajan düşünce akışı, teşhis raporlama ekranı; canlı demo provası | Eksiksiz demo ortamı |
| **10** | Deneylerin tekrarlanması, performans maliyet analizi (**E4, E5**); şartlı konular | Deneysel sonuç tabloları |
| **11** | Tez/proje raporunun yazımı ve tamamlanması | Rapor taslağı |
| **12** | Sunum hazırlığı, son provalar ve teslim | Teslime hazır bitirme projesi |
