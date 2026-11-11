# 🛡️ Otonom Siber Savunma ve Sistem İyileştirme Mimarisi (CyberHybridNet)
## Dokümantasyon Rehberi ve Dizin İndeksi

Bu dizin, **CyberHybridNet** tabanlı otonom siber savunma, mikroservis mimarisi ve gerçek araç tabanlı simülasyon altyapısının tüm teknik belgelerini içermektedir. Dokümantasyon, doğrudan projenin çalışan kaynak kodları, konfigürasyon dosyaları ve mimari bileşenleri temel alınarak hazırlanmıştır.

---

### 📚 Doküman Listesi ve İçerik Haritası

1. **[01_PROJE_OZETI.md](01_PROJE_OZETI.md):**
   * Projenin temel amacı, çözdüğü problemler, klasik siber güvenlik yöntemlerinden farkları ve kapalı döngü otonom savunma vizyonu.
2. **[02_MIMARI.md](02_MIMARI.md):**
   * Uçtan uca sistem veri akışı, izole Docker konteyner ağı (6 servis), detaylı kod ve klasör haritası ve temel API uç noktaları.
3. **[03_YAPAY_ZEKA_MODELI.md](03_YAPAY_ZEKA_MODELI.md):**
   * CyberHybridNet derin öğrenme sinir ağının katman yapısı (1D-CNN + BiLSTM + Tek Başlı Zamansal Dikkat), loglardan çıkarılan 24 özniteliğin anlamları, 6 tehdit sınıfı ve eğitim süreci özeti.
4. **[04_AJANLAR_VE_KARARLAR.md](04_AJANLAR_VE_KARARLAR.md):**
   * Savunma bileşenleri (Gözlemci, Teşhis Analisti, Denetçi, Müdahale Planlayıcısı, İcra Motoru), kesintisiz 3 saniyelik savunma işçisi (`continuous_defense_worker`), karar ve nöral güven eşikleri, aşılmaz güvenlik kuralları (`check_allowlist` ve Guardrails), Dashboard canlı telemetri akışı (`LiveTelemetryStream`) ve karantina (TTL) mekanizması.
5. **[05_CALISTIRMA_VE_DEMO.md](05_CALISTIRMA_VE_DEMO.md):**
   * Projeyi çalıştırma komutları, test adımları, simülasyon tetikleyici uç noktaları ve jüri sunumu için adım adım senaryo demo akışı.
6. **[06_EGITIM_VE_ARACLAR_RAPORU.md](06_EGITIM_VE_ARACLAR_RAPORU.md):**
   * Kullanılan 5 gerçek siber güvenlik aracı (`k6`, `slowhttptest`, `hydra`, `ffuf`, `sqlmap`), 14 simülasyon senaryosunun haritası, 1.694 sekansın gerçek dağılımı (198 araç / 851 meşru / 645 python), Dashboard butonlarının çağırdığı sürücüler ve CyberHybridNet modelinin uçtan uca eğitim detayları (AdamW, Cosine Annealing, Ağırlıklı CrossEntropyLoss, Z-score sıfır sızıntı).
7. **[TRAFIK_TASARIMI.md](TRAFIK_TASARIMI.md):**
   * Çok vektörlü L7 siber saldırı simülasyonu, 5 personalı müşteri davranış modeli, endüstri standardı araç konteyneri (`k6`, `ffuf`, `hydra`, `slowhttptest`, `sqlmap`) ve veri boru hattı mimari tasarım belgesi.
8. **[VERI_URETIMI_RAPORU.md](VERI_URETIMI_RAPORU.md):**
   * Docker ortamında gerçek mikroservis istekleri ve araçlarla üretilmiş 11.146 Nginx erişim logu, 1.694 sekans tensörü, sınıf dağılımı, %70 Train / %15 Val / %15 Test (görülmemiş araçlar izole) ayrımı ve sıfır sızıntı doğrulama raporu.

---

### 🖼️ Görsel Referans
* **[PROJE_MIMARI_INFOGRAPHIC_TR.jpg](PROJE_MIMARI_INFOGRAPHIC_TR.jpg):** Sistemin 5 aşamasını (Trafik Kaynakları, Ağ Geçidi ve Mikroservisler, 24B Öznitelik Motoru, CyberHybridNet Modeli, Denetçi ve Karar İcra) özetleyen Türkçe mimari infografik şeması.
