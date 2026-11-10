# 01. Proje Özeti ve Temel Vizyon

## 1. Projenin Adı ve Amacı
Bu projenin adı **Otonom Siber Savunma ve Sistem İyileştirme Mimarisi (CyberHybridNet)**'tir. 

Projenin temel amacı; bir e-ticaret platformunu oluşturan mikroservislere (birbirinden bağımsız çalışan küçük web servislerine) yönelik siber saldırıları hiçbir insan güvenlik uzmanına ihtiyaç duymadan gerçek zamanlı tespit eden, saldırgan kaynakları ağ geçidinde (Nginx) anında engelleyen ve servis arızalarında sistemi kendi kendine onaran (**kendi kendini iyileştiren / self-healing**) kapalı döngü bir siber savunma altyapısı kurmaktır.

---

## 2. Çözülen Temel Problemler

Geleneksel web altyapılarında ve siber güvenlik operasyonlarında üç temel darboğaz bulunmaktadır:

1. **İnsan Bağımlılığı ve Müdahale Gecikmesi:**
   * Klasik sistemlerde bir saldırı gerçekleştiğinde, Güvenlik Operasyon Merkezi (SOC) analistleri logları (erişim kayıtlarını) inceler, saldırgan IP adresini tespit eder ve güvenlik duvarına kural ekler. Bu süreç dakikalar hatta saatler alabilir; geç kalındığında sistem çöker.
2. **Yanlış Alarmlar ve Meşru Müşteriyi Engelleme Riski (False Positive):**
   * Kural tabanlı basit güvenlik sistemleri, yoğun istek trafiğini doğrudan DoS (hizmet engelleme) saldırısı zanneder. Örneğin popüler bir indirim kampanyasında (Flash Crowd / meşru izdiham) sisteme akın eden gerçek müşterileri engelleyerek işletmeyi maddi zarara uğratır.
3. **Servis Çökmelerinde Hizmet Kesintisi:**
   * Kritik bir mikroservis (örneğin ödeme kasası) arızalandığında veya aşırı yük altında kilitlendiğinde, manuel müdahale gelene kadar tüm sipariş süreci felç olur.

---

## 3. Geliştirilen Çözüm ve Temel Felsefe

Bu proje, söz konusu problemleri çözmek için üç temel sacayağı üzerine kurulmuştur:

### A. Kapalı Döngü Otonom Yönetim (MAPE-K Döngüsü)
Sistem, otonom bilişimde (kendi kendini yöneten bilgisayar sistemlerinde) standart kabul edilen **MAPE-K** döngüsünü işletir:
* **Gözlemle (Monitor):** Nginx erişim kayıtlarını sürekli okur ve analiz eder.
* **Analiz Et (Analyze):** Geliştirilen derin öğrenme modeliyle (CyberHybridNet) trafiğin meşru mu yoksa saldırı mı olduğunu sınıflandırır.
* **Planla (Plan):** Tehdidin türüne ve güven oranına göre savunma veya iyileştirme adımlarını planlar.
* **Uygula (Execute):** Alınan kararı Nginx veya Docker üzerinde saniyeler içinde icra eder.

### B. CyberHybridNet Hibrit Derin Öğrenme Omurgası
Saldırıları tespit etmek için metin tabanlı yavaş dil modelleri yerine; uzamsal (yerel öznitelik ilişkileri) ve zamansal (zaman içindeki değişimler) dinamikleri aynı anda yakalayan özel bir derin öğrenme modeli (1D-CNN + BiLSTM + Tek Başlı Zamansal Dikkat) geliştirilmiştir. Model, her istemcinin ağ davranışını 24 farklı matematiksel ve istatistiksel gösterge üzerinden inceler.

### C. Masum Kullanıcıyı Koruma ve Sıfır Yanlış Alarm Hedefi
Sistem, kampanya izdihamı (Flash Crowd) ile DoS saldırısını birbirinden ayırmak için isteklerin dağılımına bakar:
* Eğer yüksek trafik tek bir IP adresinden geliyorsa bu bir **DoS saldırısıdır** ve engellenir.
* Eğer yüksek trafik onlarca farklı IP adresine dengeli dağılmışsa ve hata oranı sıfıra yakınsa, bu bir **meşru müşteri izdihamıdır**; sistem engelleme yapmaz ve müşterileri korur.

### D. Sınırlandırılmış Özerklik (Guardrails ve Kırmızı Çizgiler)
Yapay zekanın kendi başına kontrolsüzce kritik altyapıyı kilitlemesini engellemek için kod seviyesinde aşılmaz kurallar (kırmızı çizgiler) tanımlanmıştır. Sistem bileşenleri (veritabanları, ağ geçidi, ödeme servisleri) asla engellenemez ve 60 saniyede yapılabilecek engelleme sayısı sınırlandırılarak sistemin kararlılığı güvenceye alınır.

### E. Kendi Kendini İyileştirme (Self-Healing Failover)
Birincil ödeme servisinde arıza meydana geldiğinde, savunma sistemi durumu fark eder ve sipariş servisine talimat vererek trafiği hazır bekleyen sıcak yedek (warm standby) ödeme servisine yönlendirir. Arıza giderildiğinde trafik otomatik olarak tekrar ana servise döndürülür (failback).
