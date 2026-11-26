# 06. Siber Güvenlik Araçları, Simülasyon Altyapısı ve Model Eğitimi Raporu

Bu belge; projemizde kullanılan endüstri standardı gerçek siber güvenlik araçlarını, özel geliştirilmiş Python trafik simülatörlerini, toplanan 1.694 adet sekans tensörünün gerçek dağılımını, canlı web kontrol panelindeki butonların çalışma mekanizmasını ve **CyberHybridNet** derin öğrenme modelinin uçtan uca eğitim detaylarını hiçbir teknik ayrıntıyı gizlemeden, sade ve anlaşılır bir dille sunmaktadır.

---

## 1. Kullanılan 5 Gerçek Siber Güvenlik ve Yük Aracı Nedir?

Projemizin simülasyon konteyneri (`cyber-simulation-v2`), yapay Python taklitlerinin ötesine geçerek siber güvenlik dünyasında ve kurumsal yazılım sektöründe kabul görmüş **5 adet bağımsız Linux ikilisini (binary)** doğrudan sistem seviyesinde barındırır. Bu araçlar Python kodu değildir; Go ve C/C++ dilleriyle derlenmiş yüksek performanslı saldırı ve test motorlarıdır:

```text
/usr/local/bin/k6          --> k6 v0.54.0 (Grafana Labs - Go)
/usr/bin/slowhttptest      --> slowhttptest v1.9.0 (Sergey Shekyan - C++)
/usr/bin/hydra             --> THC-Hydra v9.5 (The Hacker's Choice - C)
/usr/local/bin/ffuf        --> ffuf v2.1.0 (joohoi - Go)
/usr/local/bin/sqlmap      --> sqlmap v1.10.11 (sqlmapproject - Python/CLI)
```

### A. `k6` (Geliştirici: Grafana Labs)
* **Dünyada Ne İşe Yarar?** Grafana Labs tarafından geliştirilen `k6`, modern mikroservis mimarilerinin, API ağ geçitlerinin ve web sitelerinin yüksek trafik altındaki dayanıklılığını ölçmek için dünya genelinde kullanılan lider açık kaynaklı yük ve stres testi aracıdır.
* **Saldırı Simülasyonundaki Rolü:** Tek bir istemciden sunucuya saniyede binlerce eşzamanlı HTTP isteği göndererek sunucu bant genişliğini ve işlemci kapasitesini tüketme (Hacimsel L7 DoS / HTTP Flood) kabiliyetine sahiptir.
* **Bizim Projede Ne Yapar?** `dos_k6_flood.yaml` senaryosunda Nginx kapısına (`/orders`) çok sayıda eşzamanlı bağlantı ile yüklenir. Sunucunun istek hızı grafiğinde devasa bir tepe dalgası oluşturarak modelin DoS saldırısını tespit etmesi için gerçekçi veri üretir.

### B. `slowhttptest` (Geliştirici: Sergey Shekyan / Açık Kaynak)
* **Dünyada Ne İşe Yarar?** Uygulama katmanında (L7) çalışan ve tespiti en zor olan **"Slowloris"** saldırılarını gerçekleştirmek ve sistemlerin buna karşı direncini ölçmek için geliştirilmiş bir adli güvenlik test aracıdır.
* **Slowloris Saldırısı Nedir?** Klasik DoS saldırıları gibi sunucuyu istek yağmuruna tutmaz! Tam aksine, sunucuya az sayıda bağlantı açar ve HTTP başlıklarını (headers) kasıtlı olarak saniyede bir harf gibi aşırı yavaş gönderir. Sunucu *"istemci henüz isteğini bitirmedi, bekleyeyim"* diyerek bağlantı soketlerini açık tutar. Kısa sürede sunucunun tüm boş soketleri dolar ve meşru müşteriler siteye hiç bağlanamaz hale gelir.
* **Bizim Projede Ne Yapar?** `dos_slowhttptest.yaml` senaryosunda kullanılır. Eğitim kümesinde modele hiç gösterilmemiş, **izole test kümesinde (`test.npz`) tutulmuştur.** Model, eğitimde görmediği bu sinsi yavaş DoS tekniğini akademik test aşamasında ilk kez gördüğünde %100 başarıyla yakalamıştır.

### C. `THC-Hydra` (`hydra` - Geliştirici: The Hacker's Choice / van Hauser)
* **Dünyada Ne İşe Yarar?** Yaklaşık 20 yıldır siber güvenlik ve sızma testi (penetration testing) alanının en hızlı ve en tanınan ağ kaba kuvvet (brute-force) parola kırma aracıdır. Kali Linux gibi güvenlik dağıtımlarının temel bileşenidir.
* **Kaba Kuvvet (Brute-Force) Nedir?** Bir web giriş formuna (`/auth/login`) bir sözlükten binlerce kullanıcı adı ve şifre kombinasyonunu insan hızının yüzlerce katı hızla deneyerek sisteme sızmaya çalışma eylemidir.
* **Bizim Projede Ne Yapar?** `bruteforce_hydra.yaml` senaryosunda kimlik doğrulama servisimize (`/auth/login`) peş peşe yetkisiz giriş dener. Nginx erişim loglarında `HTTP 401 Unauthorized` hata kodlarının yükselmesini sağlar ve modelin kaba kuvvet saldırısı imzasını tanımasını sağlar.

### D. `ffuf` (Fuzz Faster U Fool - Geliştirici: joohoi / Açık Kaynak)
* **Dünyada Ne İşe Yarar?** Go diliyle yazılmış, dünyadaki siber güvenlik araştırmacılarının ve etik hacker'ların web sitelerinde gizlenmiş dosyaları, unutulmuş yedekleri ve yönetim dizinlerini bulmak için kullandığı ultra hızlı bir web dizin keşif (fuzzing) aracıdır.
* **Dizin Taraması (Fuzzing) Nedir?** Saldırganın sunucuda gizli `/.env`, `/.git`, `/admin`, `/backup.sql`, `/phpmyadmin` gibi yolların olup olmadığını anlamak için sözlükteki yüzlerce yolu rastgele talep etmesidir.
* **Bizim Projede Ne Yapar?** `scanning_ffuf.yaml` senaryosunda sunucumuzda var olmayan yüzlerce adresi arar. Peş peşe `HTTP 404 Not Found` hataları ve yüksek tekil yol çeşitliliği üreterek modelin zafiyet keşif taramalarını (SCANNING) öğrenmesini sağlar.

### E. `sqlmap` (Geliştirici: sqlmapproject - Miroslav Stampar & Bernardo Damele)
* **Dünyada Ne İşe Yarar?** Veritabanı yönetim sistemlerindeki SQL Injection (SQL Enjeksiyonu) açıklarını otomatik olarak tespit eden ve istismar eden, dünya çapında 1 numaralı standart güvenlik aracıdır.
* **SQL Injection Nedir?** Bir web parametresine veya form kutusuna veritabanını kandıracak SQL komutları (örneğin `' OR 1=1 --`) yazarak veritabanındaki tüm müşteri bilgilerini ve şifreleri çalma yöntemidir.
* **Bizim Projede Ne Yapar?** `scanning_sqlmap.yaml` senaryosunda `/orders` uç noktasındaki parametreler üzerinde otomatik SQL enjeksiyon sondaları dener. Modelin eğitiminde **kullanılmamış**, sadece **izole test kümesinde (`test.npz`)** yer almıştır. Model, `sqlmap`'in gönderdiği karmaşık URL karakterlerini ve tırnak işaretlerini ilk kez testte görmesine rağmen başarıyla tespit etmiştir.

---

## 2. Bizim Yazdığımız Python Simülatörleri ile Gerçek Araçların Farkı

Sistemimizde neden hem gerçek araçlar hem de Python simülatörleri bulunmaktadır?

1. **Gerçek Araçların Gücü:** `k6`, `ffuf`, `hydra`, `slowhttptest` ve `sqlmap` araçları; saldırının **ağ hızı, soket davranışı ve ikili paket yapısını** gerçeğe %100 uygun biçimde üretir.
2. **Özel Davranış Simülatörlerinin Gerekliliği:** Ancak dünyadaki hiçbir hazır araç, e-ticaret sitemizde gezinip sepete ürün ekleyen gerçek bir müşteriyi (insan düşünme süreleri, rastgele ürün inceleme, arada bir hatalı linke tıklama) veya sunucuya sinsice sızıp belirli aralıklarla kalp atışı sinyali (C2 beaconing) gönderen gelişmiş bir zararlı yazılımı tek başına simüle edemez.
3. **Rol Dağılımı:**
   * **`normal_traffic.py` (Meşru Müşteri Simülatörü):** 5 farklı kullanıcı personası (Hızlı vitrin gezen, kararsız müşteri, sakar 404 kullanıcısı, otomatik fiyat botu ve indirim izdihamı) ile sistemi gerçek bir e-ticaret mağazası gibi canlı tutar.
   * **`python_driver.py` (Özel Saldırı Sürücüsü):** Zararlı yazılım C2 iletişimi, `/orders/export` üzerinden büyük veri sızdırma (exfiltration), parola püskürtme (password spraying) ve dalgalı L7 DoS gibi özel siber saldırı kalıplarını üretir.

### 14 Simülasyon Senaryosunun Tam Eşleşme Tablosu:

| Senaryo Dosyası (`scenarios/*.yaml`) | Tehdit Sınıfı | Çalıştırıcı Sürücü (Driver) | Kullanılan Araç / Yöntem |
| :--- | :--- | :--- | :--- |
| **`dos_k6_flood.yaml`** | `DOS` | **`k6`** | **`k6` İkilisi** (Yüksek Eşzamanlı HTTP Flood) |
| **`dos_slowhttptest.yaml`** | `DOS` | **`slowhttptest`** | **`slowhttptest` İkilisi** (Slowloris Soket Tüketme) |
| **`bruteforce_hydra.yaml`** | `BRUTEFORCE` | **`hydra`** | **`THC-Hydra` İkilisi** (/auth/login Sözlük Saldırısı) |
| **`scanning_ffuf.yaml`** | `SCANNING` | **`ffuf`** | **`ffuf` İkilisi** (Dizin ve Dosya Fuzzing) |
| **`scanning_sqlmap.yaml`** | `SCANNING` | **`sqlmap`** | **`sqlmap` İkilisi** (Otomatik SQL Injection Taraması) |
| **`normal_baseline.yaml`** | `NORMAL` | `normal_persona` | `normal_traffic.py` (5 Kişilik Meşru Müşteri Akışı) |
| **`flash_crowd.yaml`** | `FLASH_CROWD` | `normal_persona` | `normal_traffic.py` (40 IP Yüksek Hacimli İndirim İzdihamı) |
| **`dos_pulsating.yaml`** | `DOS` | `python_custom` | `python_driver.py` (3s Darbe, 1s Sessizlik Dalgalı DoS) |
| **`bruteforce_spray.yaml`** | `BRUTEFORCE` | `python_custom` | `python_driver.py` (Çok Kullanıcılı Parola Püskürtme) |
| **`bruteforce_sqli.yaml`** | `BRUTEFORCE` | `python_custom` | `python_driver.py` (SQLi Kimlik Doğrulama Bypass) |
| **`scanning_owasp.yaml`** | `SCANNING` | `python_custom` | `python_driver.py` (OWASP Top 10 Traversal & XSS) |
| **`api_scraping_sample.yaml`** | `SCANNING` | `python_custom` | `python_driver.py` (Agresif API Veri Kazıma) |
| **`malware_c2_exfil.yaml`** | `MALWARE` | `python_custom` | `python_driver.py` (C2 Sinyali & Büyük Veri Sızdırma) |
| **`malware_c2_stealth.yaml`** | `MALWARE` | `python_custom` | `python_driver.py` (1.5s Periyotlu Sinsi Kalp Atışı) |

---

## 3. Mevcut Veri Setindeki (1.694 Sekans) ve Dashboard Butonlarındaki Gerçek Durum

### A. Veri Kümelerindeki Gerçek Araç vs Python Dağılımı:
NumPy veri kümeleri (`train.npz`, `val.npz`, `test.npz`) içerisindeki her bir sekansın etiket kaydından çıkarılan **kesin ve doğrulanmış dağılım**:

```
[ TOPLAM: 1.694 SEKANS TENSÖRÜ (8 Adım x 24 Öznitelik) ]
  ├── 1. GERÇEK ARAÇLAR (k6, slowhttptest, ffuf, hydra, sqlmap) :  198 sekans (%11.7)
  ├── 2. MEŞRU MÜŞTERİ VE İZDİHAM MOTORU (normal_traffic.py)      :  851 sekans (%50.2)
  └── 3. ÖZEL PYTHON SALDIRI MOTORU (python_driver.py)           :  645 sekans (%38.1)
```

#### Kümeler Bazında Ayrıntılı Döküm:

| Sürücü / Araç Grubu | Eğitim Kümesi (Train) | Doğrulama Kümesi (Val) | Test Kümesi (Test) | TOPLAM SEKANS |
| :--- | :---: | :---: | :---: | :---: |
| **`k6` (Gerçek DoS Aracı)** | 69 | 17 | 20 | **106** |
| **`slowhttptest` (Gerçek Slowloris)** | **0** *(İzole)* | **0** *(İzole)* | 29 | **29** |
| **`ffuf` (Gerçek Dizin Tarayıcı)** | 22 | 4 | 2 | **28** |
| **`hydra` (Gerçek Parola Kırıcı)** | 17 | 4 | 2 | **23** |
| **`sqlmap` (Gerçek SQLi Tarayıcı)** | **0** *(İzole)* | **0** *(İzole)* | 12 | **12** |
| **GERÇEK ARAÇLAR ALTTOPLAMI** | **108 sekans** | **25 sekans** | **65 sekans** | **198 sekans** |
| `normal_traffic.py` (Meşru Müşteriler) | 411 | 87 | 89 | **587** |
| `flash_crowd` (Kampanya İzdihamı) | 184 | 39 | 41 | **264** |
| `python_driver.py` (Özel Saldırılar) | 273 | 57 | 315 | **645** |
| **GENEL TOPLAM** | **976 sekans** | **208 sekans** | **510 sekans** | **1.694 sekans** |

> **Akademik İzolasyon Notu:** `slowhttptest` ve `sqlmap` araçları eğitim kümesine **kesinlikle sokulmamış**, yalnızca 510 sekanslık görülmemiş araç test kümesine (`test.npz`) ayrılmıştır. Böylece modelin aracı ezberlemediği, saldırının özündeki L7 anomalilerini tespit ettiği kanıtlanmıştır.

### B. Dashboard Butonları Canlı Sistemde Neyi Çağırıyor?
Web kontrol panelindeki ([`dashboard/src/app/page.tsx`](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/dashboard/src/app/page.tsx)) 5 saldırı butonuna basıldığında arka planda [`agents/main.py`](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/agents/main.py) içindeki `/api/simulation/attack` uç noktası tetiklenir:

```python
# agents/main.py (Satır 349-355):
scenario_map = {
    "dos": "simulation/v2/scenarios/dos_pulsating.yaml",       # -> python_custom
    "bruteforce": "simulation/v2/scenarios/bruteforce_sqli.yaml",   # -> python_custom
    "scan": "simulation/v2/scenarios/scanning_owasp.yaml",     # -> python_custom
    "flash_crowd": "simulation/v2/scenarios/flash_crowd.yaml", # -> normal_persona
    "malware": "simulation/v2/scenarios/malware_c2_exfil.yaml" # -> python_custom
}
```

* **Mevcut Durum:** Canlı panel butonları şu an `python_custom` sürücüsüyle çalışan özel saldırı senaryolarını tetiklemektedir.
* **Gerçek Araçlara Bağlama:** İstenirse `agents/main.py` dosyasındaki bu sözlük tek satırla güncellenerek butonlar doğrudan gerçek Linux ikililerine bağlanabilir:
  * `"dos": "simulation/v2/scenarios/dos_k6_flood.yaml"` ➔ **k6 ikilisi çalışır.**
  * `"bruteforce": "simulation/v2/scenarios/bruteforce_hydra.yaml"` ➔ **Hydra ikilisi çalışır.**
  * `"scan": "simulation/v2/scenarios/scanning_ffuf.yaml"` ➔ **ffuf ikilisi çalışır.**

---

## 4. `CyberHybridNet` Modeli Nasıl Eğitildi? (`agents/ml/train.py` Eğitim Detayları)

Modelin eğitimi, [`agents/ml/train.py`](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/agents/ml/train.py) betiği üzerinden PyTorch kütüphanesi kullanılarak gerçekleştirilmiştir. Eğitim sürecinde uygulanan adımlar ve matematiksel yöntemler aşağıda sadeleştirilerek açıklanmıştır:

### A. Sıfır Sızıntılı Z-Score Normalizasyonu (`norm_stats.npz`)
* **Amaç:** Farklı birimlerdeki öznitelikleri (örneğin istek hızı `30 req/s` iken durum kodu oranı `0.05` veya bayt boyutu `45.000 byte`) sinir ağının anlayabileceği standart bir ölçeğe (ortalama 0, varyans 1) getirmek.
* **Formül:** Her öznitelik için ortalama ($\mu$) ve standart sapma ($\sigma$) hesaplanır:
  $$X_{norm} = \frac{X - \mu_{train}}{\sigma_{train}}$$
* **Sıfır Sızıntı Prensibi (Kural 4):** $\mu_{train}$ ve $\sigma_{train}$ parametreleri **SADECE ve SADECE `train.npz` (976 sekans)** üzerinden hesaplanır. Doğrulama (`val.npz`) ve Test (`test.npz`) kümeleri bu hazır parametrelerle dönüştürülür. Test verisinin ortalaması hesaplamaya katılmaz; böylece gelecekteki verinin eğitime sızması (Data Leakage) engellenir.
* **Sıfır Bölme Koruması:** Bazı özellikler (örneğin eğitimde hiç 500 hatası olmaması) sıfır varyansa sahip olabilir. Sayıların sonsuza patlamasını önlemek için standart sapması $10^{-3}$'ten küçük olan özelliklerin sapması doğrudan $1.0$ kabul edilmiştir:
  $$\sigma_{norm} = \begin{cases} 1.0, & \sigma_{train} < 10^{-3} \\ \sigma_{train}, & \text{diğer} \end{cases}$$

### B. Ağırlıklı Çapraz Entropi Kayıp Fonksiyonu (Weighted CrossEntropyLoss)
* **Problem:** Veri kümesinde `NORMAL` sınıfı 468 adet iken, `MALWARE` sınıfı 53 adettir. Standart kayıp fonksiyonu kalabalık sınıfa odaklanıp azınlık sınıflarını görmezden gelebilir.
* **Ters Frekans Ağırlıklandırması (Inverse Class Frequency):** Azınlık sınıfların yaptığı hatalara daha büyük ceza verilir:
  $$w_c = \min\left(\frac{N_{total}}{K \cdot N_c}, 8.0\right)$$
  *(Burada $N_{total}$ toplam örnek sayısı, $K=6$ sınıf sayısı, $N_c$ ise o sınıfın örnek sayısıdır. Aşırı uç ağırlıkları engellemek için tavan sınır 8.0 olarak kısıtlanmıştır).*
* **Masum Müşteriyi Koruma Çarpanı (%20 İlave Ağırlık):** Meşru müşteriyi yanlışlıkla saldırgan sanıp engellemenin (False Positive) kurumsal maliyeti çok büyüktür. Bu sebeple `NORMAL` ($w_0$) ve `FLASH_CROWD` ($w_1$) sınıflarının kayıp ağırlığına **%20 ek ceza çarpanı ($\times 1.2$)** uygulanmıştır. Böylece model meşru kullanıcıları saldırgan sanmaktan özellikle kaçınmayı öğrenmiştir.

### C. Optimizasyon Algoritması: `AdamW`
* **Kullanılan Optimizer:** `torch.optim.AdamW(model.parameters(), lr=1e-3, weight_decay=1e-4)`
* **Başlangıç Öğrenme Oranı ($lr$):** $10^{-3}$ ($0.001$).
* **Ağırlık Sönümleme ($weight\_decay$):** $10^{-4}$ (L2 Düzenlileştirmesi). Model ağırlıklarının aşırı büyümesini cezalandırarak aşırı ezberlemeyi (overfitting) engeller.

### D. Öğrenme Oranı Zamanlayıcısı: `CosineAnnealingLR`
* **Kullanılan Scheduler:** `torch.optim.lr_scheduler.CosineAnnealingLR(optimizer, T_max=30, eta_min=1e-5)`
* **Mantık:** Eğitimin başında öğrenme oranı $0.001$ seviyesindeyken adımlar büyüktür ve model hızla öğrenir. 30 epoch boyunca öğrenme oranı bir kosinüs dalgası gibi yumuşakça azalarak minimum seviyeye ($10^{-5}$) iner. Bu sayede model global minimum noktasına yaklaşırken aşırı sıçramalar yapmadan en kararlı noktada durur.

### E. Gradyan Kırpma (Gradient Clipping)
* **Kullanılan Fonksiyon:** `nn.utils.clip_grad_norm_(model.parameters(), max_norm=1.5)`
* **Mantık:** BiLSTM gibi tekrarlayan (recurrent) sinir ağı katmanlarında, uzun zaman adımları boyunca geriye yayılım yapılırken gradyanlar kontrolsüzce büyüyebilir (Exploding Gradients). Gradyan normunun azami $1.5$ ile sınırlandırılması eğitimin aniden bozulmasını engeller.

### F. En İyi Model Seçim Kriteri (Bileşik Checkpoint Skoru)
* **Kayıt Yeri:** `agents/ml/weights/cyber_hybrid_net.pt`
* **Kriter:** Çoğu temel projede model sadece doğrulama doğruluğuna (accuracy) bakılarak kaydedilir. Ancak dengesiz veri kümelerinde accuracy yanıltıcıdır. Bu sebeple her epoch sonunda model şu **Bileşik Başarı Skoru** ile değerlendirilmiştir:
  $$\text{Score} = (\text{Val\_Macro\_F1} \times 10.0) - \text{Val\_Loss}$$
* Model sadece Macro-F1'i yükselttiğinde değil, aynı zamanda doğrulama kaybını (val_loss) düşürdüğünde de ağırlıklar diske yazılır. Böylece hem tüm sınıfları eşit derecede doğru tahmin eden hem de tahminlerinden emin olan en dengeli ağırlıklar kaydedilmiştir.

### G. Eğitim Özeti Tablosu:

| Parametre | Değer / Açıklama |
| :--- | :--- |
| **Model Mimarisi** | CyberHybridNet (1D-CNN + Çift Yönlü BiLSTM + Tek Başlı Zamansal Dikkat) |
| **Girdi Boyutu** | `[batch_size=32, 8 zaman adımı, 24 öznitelik]` |
| **Toplam Epoch** | 30 Epoch |
| **Batch Boyutu** | 32 (Train: shuffle=True, Val/Test: shuffle=False) |
| **Donanım & Süre** | NVIDIA CUDA Hızlandırması ile **7.61 saniye** |
| **Test Başarımı** | 510 görülmemiş sekans üzerinde **%97.45 Doğruluk, %96.97 Macro-F1, %0.00 FPR** |
| **Çıkarım Hızı** | Numune başına **0.0489 ms** (~49 mikrosaniye) |
