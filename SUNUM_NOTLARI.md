# Bitirme Projesi Danışman Sunumu Notları & Slayt İçerikleri
**Dosya Adı:** `Bitirme_Projesi_Sunum.pptx` (16:9 Geniş Ekran, Modern Koyu Tema)

Bu dosya, PowerPoint sunumunun slayt başlıklarını, slaytta yer alan özet metinleri ve danışman hocana sunum yaparken kullanabileceğin **konuşma ipuçlarını (speaker notes)** içerir.

---

### Slayt 1: Kapak Slaytı
- **Üst Başlık:** Fırat Üniversitesi | Teknoloji Fakültesi | Yazılım Mühendisliği
- **Ana Başlık:** Otonom Mikroservis Tehdit Tespiti ve Kendi Kendini İyileştiren Ağ Savunma Sistemi
- **Alt Başlık:** Çok Ajanlı (Multi-Agent) ve LLM Destekli Otonom Siber Savunma Mimarisi
- **Özet Kartı:**
  - Konteynerli laboratuvar ağında kapalı döngü (closed-loop) otonom savunma kavram kanıtı (PoC).
  - Üç Ajanlı Yapı (Gözlem, Teşhis, Müdahale) + IBM MAPE-K Referans Modeli.
  - Model eğitimi gerektirmeyen, doğrudan LLM akıl yürütmesi ve araç kullanımı (function calling) tabanlı mimari.
- **Konuşma İpucu:** *"Hocam merhaba. Bugün bitirme projemi daha önce sunduğum öneri doğrultusunda netleştirdiğim mimariyle sunmak istiyorum. Projemiz, mikroservis ortamlarında insan müdahalesine gerek kalmadan tehditleri tespit eden, kademeli olarak savunan ve arızalanan servisleri kendi kendine iyileştiren çok ajanlı bir yapay zekâ savunma sistemidir."*

---

### Slayt 2: Problem ve Motivasyon
- **1. Mikroservis Dinamikleri:** Dağıtık ve sürekli değişen trafik, geniş saldırı yüzeyi, geleneksel güvenlik ekiplerinin (SOC) gecikmesi.
- **2. Klasik Yöntemlerin Sınırları:** Statik eşiklerin ani meşru yoğunlukları (flash crowd) DoS sanması, klasik modellerin sürekli yeniden eğitim külfeti, kararların gerekçelendirilememesi (kara kutu).
- **3. LLM Ajanlarının Gücü:** Bir güvenlik uzmanı gibi bağlamsal akıl yürütme, fonksiyon çağırma (tools) ile derinlemesine sorgulama ve Türkçe gerekçeli otonom karar alma.
- **Konuşma İpucu:** *"Klasik kurallar veya sabit eşikler, örneğin bir e-ticaret sitesinde kampanya anında gelen ani meşru ziyaretçileri (flash crowd) DoS saldırısı sanıp engelleyebiliyor. Biz burada klasik model eğitimi yerine, güvenlik verilerini bir uzman gibi inceleyen, araçlar çağırıp durumu araştıran LLM ajanlarını konumlandırdık."*

---

### Slayt 3: Kuramsal Çerçeve (IBM MAPE-K Modeli)
- **Monitor (Gözlem Ajanı):** Nginx gateway log'larından periyodik zaman pencerelerinde toplam ve IP bazlı özet metrikleri çıkarır.
- **Analyze (Teşhis Ajanı - LLM):** Trafik özetlerini ve olay geçmişini değerlendirir, fonksiyon çağırarak şüpheli kaynakları sorgular, DoS/DDoS/brute-force/flash crowd ayrımı yapar.
- **Plan (Müdahale Ajanı - LLM):** Teşhis raporuna göre en uygun kademeli aksiyonu seçer (hız sınırı, IP engeli, izolasyon, servisi yeniden başlatma, yedeğe geçiş).
- **Execute (Uygulayıcı Kod):** Katı guardrail kontrolleri (allowlist, şema kontrolü) sonrası eylemi Docker ve Nginx üzerinde icra eder.
- **Knowledge (Ortak Hafıza):** Olay günlüğü, tekilleştirme ve açık olayların yaşam döngüsü takibi.
- **Konuşma İpucu:** *"Sistem mimarimiz otonom bilişim dünyasının temel standardı olan IBM'in MAPE-K modeliyle birebir örtüşüyor. Gözlem monitör eder, Teşhis analiz eder, Müdahale planlar, Uygulayıcı icra eder ve ortak olay hafızası knowledge tabanını oluşturur."*

---

### Slayt 4: Sistem Mimarisi ve Bileşenler
- **1. Hedef Ağ:** Nginx Gateway, Auth, Sipariş, Ödeme ve Ödeme Yedek Servisi (Warm Standby).
- **2. Trafik Kaynakları:** Locust meşru trafik konteynerleri ve izole saldırgan konteynerler (DoS, DDoS, brute-force, tarama).
- **3. Savunma Ajanları:** FastAPI ile mikroservis olarak koşan Gözlem, Teşhis ve Müdahale ajanları + Yerel Ollama (Llama 3.2 / Qwen 2.5) veya bulut LLM.
- **4. Canlı Web Paneli:** Next.js ve React Flow ile düğüm durumları, anlık trafik grafikleri, ajan scratchpad düşünce akışı ve olay raporları.
- **Konuşma İpucu:** *"Tüm sistem Docker Compose üzerinde izole bir ağda çalışıyor. Gateway log'ları paylaşımlı volume üzerinden Gözlem Ajanına akıyor. LLM tarafında tamamen ücretsiz ve yerel olan Ollama'yı kullanıyoruz; böylece internet kesilse bile sistem tek bir dizüstü bilgisayarda otonom çalışabiliyor."*

---

### Slayt 5: Ajan İşleyişi ve Uçtan Uca Akış
- **Teşhis Ajanı (LLM):** 
  - `top_sources()` ile en çok istek atan IP'leri sorgular.
  - `endpoint_distribution()` ile isteklerin nereye yoğunlaştığını görür.
  - Şüpheli durum ile flash crowd ayrımını yaparak yapılandırılmış JSON teşhis raporu üretir.
- **Müdahale Ajanı ve Guardrail'ler:**
  - Kademeli önlem: Belirsiz sinyalde hafif `rate_limit`, kesin saldırıda `block_at_gateway` veya `isolate`.
  - Kod seviyesinde güvenlik sınırları: Gateway ve kritik servisler asla kısıtlanamaz (allowlist), süre bitince kısıtlama otonom kalkar (karantina/TTL), LLM'e prompt injection olmasın diye sadece temiz sayılar iletilir.
- **Konuşma İpucu:** *"Ajanların eline sınırsız yetki vermiyoruz. Müdahale Ajanı sadece karar önerir. Uygulayıcı kodumuz katı bir allowlist denetimi yapar; örneğin LLM şaşırıp gateway'i veya veritabanını izole etmeye kalksa bile kod bunu anında engeller."*

---

### Slayt 6: Kendi Kendini İyileştirme (Self-Healing)
- **1. Akıllı Sağlık Kontrolü:** Docker yalnızca süreci çöken konteyneri yakalayabilir. Bizim sistemimiz süreç ayakta olsa dahi kilitlenen, aşırı geciken veya 500/503 veren servisleri HTTP health kontrolüyle tespit eder.
- **2. Otomatik Yeniden Başlatma:** Sağlığı bozulan konteyner otonom olarak yeniden başlatılır ve 3 başarılı kontrol geçene kadar izlenir.
- **3. Yedek Servis (Warm Standby):** Ödeme servisi çökerse Sipariş servisi anında hazır bekleyen yedek ödeme servisine yönlendirilir; ana servis düzelince otonom geri dönülür.
- **Konuşma İpucu:** *"Sistemimiz yalnızca dışarıdan gelen siber saldırıları değil, iç servis arızalarını da yönetir. Bir servis çöktüğünde veya kilitlendiğinde, kullanıcılar hata almasın diye trafik milisaniyeler içinde hazır bekleyen ikiz yedek servise aktarılır."*

---

### Slayt 7: Deneysel Değerlendirme Planı
- **Ölçülecek Metrikler:**
  - Tespit Süresi (TTD), Müdahale Süresi (TTM), LLM Karar Süresi, İyileşme Süresi.
  - Precision, Recall, F1-Score, Yanlış Alarm Oranı (FPR).
  - Saldırı altındayken meşru kullanıcı isteklerinin başarı oranı (%).
  - CPU, RAM, VRAM tüketimi ve Nginx yanıt gecikmesi (p50/p95/p99).
- **Temel Deneyler (E1 - E7):** Farklı LLM modellerinin doğruluğu (E1), saldırı türlerine göre hız (E2), flash crowd testi (E3), kaynak maliyeti (E4), araç kullanımının akıl yürütmeye etkisi (E5), prompt injection dayanıklılığı (E6) ve arıza simülasyonu iyileşme süreleri (E7).
- **Konuşma İpucu:** *"Hocam, plandaki tüm süre ve başarı oranları birer hedeftir. Tez raporuna ve dönem sonu sunumuna yalnızca 10'ar kez tekrarlanıp deneysel olarak ölçülen gerçek değerleri yazacağız."*

---

### Slayt 8: Canlı Demo Senaryosu ve 12 Haftalık Takvim
- **Canlı Demo Akışı (3-4 Dakika):**
  1. Başlangıç: Canlı topoloji ve meşru trafik akışı.
  2. DoS/Brute-force saldırısı başlatma, ajanların düşünce akışı, gateway engeli ve trafiğin normale dönüşü.
  3. Flash crowd simülasyonu ve yanlış alarmın önlenmesi.
  4. Servis arızası enjeksiyonu ve yedek servise otonom geçiş.
- **12 Haftalık Takvim:**
  - 1-3. Hafta: Ortam, Docker ağı ve log/özetleme veri hattı.
  - 4-7. Hafta: Ajanların geliştirilmesi, prompt/tools optimizasyonu ve otonom döngü.
  - 8-9. Hafta: Next.js web arayüzü ve demo ortamı.
  - 10-12. Hafta: Deneylerin koşturulması, tez raporu yazımı ve teslim.
- **Konuşma İpucu:** *"Dönem sonundaki jüride 3-4 dakikalık canlı bir demo yapacağız. Butona basıp saldırıyı başlatacağız; ajanların arka planda nasıl düşündüğünü ekranda göreceğiz ve gateway'in saldırganı saniyeler içinde nasıl engellediğini canlı göstereceğiz."*

---

### Slayt 9: Özet ve Beklenen Katkılar
- **1. Saf Ajan Tabanlı Teşhis:** Model eğitimi gerektirmeden, bağlamsal akıl yürütme ile çalışan siber savunma yaklaşımı.
- **2. Açıklanabilir Savunma (XAI):** Kararların gerekçelendirildiği ve şeffaf düşünce akışının izlenebildiği yapı.
- **3. Kapalı Döngü ve Dayanıklılık:** Tespit, engelleme ve kendi kendini iyileştirmeyi birleştiren, deneysel olarak ölçülmüş çalışan bir kavram kanıtı.
- **Konuşma İpucu:** *"Özetle projemiz; kural ezberlemeyen, eğitim veri seti gerektirmeyen, durumu bir siber güvenlik analisti gibi inceleyip anında aksiyon alan modern bir otonom savunma prototipidir."*
