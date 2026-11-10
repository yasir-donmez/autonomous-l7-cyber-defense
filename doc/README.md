# 🛡️ Otonom Siber Savunma ve Sistem İyileştirme Mimarisi (CyberHybridNet)
## Dokümantasyon Rehberi ve Dizin İndeksi

Bu dizin, **CyberHybridNet** tabanlı otonom siber savunma ve kendi kendini iyileştiren mikroservis mimarisinin tüm teknik belgelerini içermektedir. Dokümantasyon, doğrudan projenin çalışan kaynak kodları, konfigürasyon dosyaları ve mimari bileşenleri temel alınarak hazırlanmıştır.

---

### 📚 Doküman Listesi ve İçerik Haritası

1. **[01_PROJE_OZETI.md](01_PROJE_OZETI.md):**
   * Projenin temel amacı, çözdüğü problemler, klasik siber güvenlik yöntemlerinden farkları ve kapalı döngü otonom savunma vizyonu.
2. **[02_MIMARI.md](02_MIMARI.md):**
   * Uçtan uca sistem veri akışı, izole Docker konteyner ağı, detaylı kod ve klasör haritası (tüm dosyaların 1-2 cümlelik açıklaması ve kaynak yolları) ve temel API uç noktaları.
3. **[03_YAPAY_ZEKA_MODELI.md](03_YAPAY_ZEKA_MODELI.md):**
   * CyberHybridNet derin öğrenme sinir ağının katman yapısı (1D-CNN + BiLSTM + Tek Başlı Zamansal Dikkat), loglardan çıkarılan 24 özniteliğin anlamları, 6 tehdit sınıfı ve eğitim/çıkarım dosyaları.
4. **[04_AJANLAR_VE_KARARLAR.md](04_AJANLAR_VE_KARARLAR.md):**
   * Savunma ajanları (Gözlemci, Teşhis Analisti, Denetçi, Müdahale Planlayıcısı, İcra Motoru), karar ve nöral güven eşikleri, aşılmaz güvenlik kuralları (Allowlist ve Guardrails) ve yedek ödeme devretme (Failover/Failback) mekanizması.
5. **[05_CALISTIRMA_VE_DEMO.md](05_CALISTIRMA_VE_DEMO.md):**
   * Projeyi çalıştırma komutları, test adımları, simülasyon tetikleyici uç noktaları ve jüri sunumu için adım adım senaryo demo akışı.

---

### 🖼️ Görsel Referans
* **[PROJE_MIMARI_INFOGRAPHIC_TR.jpg](PROJE_MIMARI_INFOGRAPHIC_TR.jpg):** Sistemin 5 aşamasını (Trafik Kaynakları, Ağ Geçidi ve Mikroservisler, 24B Öznitelik Motoru, CyberHybridNet Modeli, Denetçi ve Karar İcra) özetleyen Türkçe mimari infografik şeması.
