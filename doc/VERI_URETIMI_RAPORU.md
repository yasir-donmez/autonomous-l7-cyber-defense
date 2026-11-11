# 📊 Sentetik Veri Üretimi ve Boru Hattı Doğrulama Raporu
## Çok Vektörlü L7 Siber Saldırı Simülasyonu, Nginx Log Toplama ve Dengeli CyberHybridNet Sekans Veri Kümesi

**Tarih:** 11 Kasım 2026  
**Uygulama Ortamı:** Docker (Konteyner Köprü Ağı: `app-net`), Windows Host + WSL2 Linux Motoru  
**Hedef Sistem:** Nginx API Gateway (`http://nginx-gateway:80`), `auth-service`, `order-service`, `payment-service`, `payment-backup`  
**Referans Tasarım Belgesi:** [`doc/TRAFIK_TASARIMI.md`](TRAFIK_TASARIMI.md)  
**Çalıştırıcı Konteyner:** `cyber-simulation-v2`  

---

## 1. Yönetici Özeti ve Temel Başarımlar

Bu rapor; [`doc/TRAFIK_TASARIMI.md`](TRAFIK_TASARIMI.md) belgesinde tasarlanan yeni nesil simülasyon altyapısının gerçek mikroservis mimarisine karşı **tam ölçekli ve sınıf dengeli olarak koşturulması**, Nginx loglarının toplanması, zemin gerçeği (ground truth) manifestosuyla etiketlenmesi ve canlı sistem koduyla ([`agents/ml/features.py`](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/agents/ml/features.py)) 24 boyutlu sekans tensörlerine dönüştürülmesi sonuçlarını sunar.

### 🎯 Ölçülen Temel Göstergeler:
* **Çalıştırılan Senaryo Sayısı:** 14 farklı senaryo x 3 Tur = **42 Senaryo Koşusu** (Tamamı başarılı)
* **Toplam Üretilen HTTP İstek Sayısı:** **11.578 adet**
* **Nginx Tarafından Kaydedilen Ham JSON Log Satırı:** **11.146 adet**
* **Üretilen Sekans Tensörü Matrisi:** **`X: (1694, 8, 24)`** (1.694 adet 8 adımlık zamansal sekans matrisi)
* **Üretilen Sınıf Etiketi Vektörü:** **`y: (1694,)`**
* **Kümeler Dağılımı:**
  * **Eğitim (Train):** 976 sekans (%57.6)
  * **Doğrulama (Val):** 208 sekans (%12.3)
  * **Test (Görülmemiş Araçlar İzole):** 510 sekans (%30.1)

---

## 2. Kullanılan Gerçek Araçlar ve Konteyner İçi Koşu Kanıtları

Simülasyon sürecinde sahte/yapay Python dizileri veya sentetik veri uydurma (oversampling/SMOTE) yöntemleri **kesinlikle kullanılmamıştır.** Tüm sekanslar `cyber-simulation-v2` Docker konteyneri içinde kurulu **endüstri standardı gerçek Linux ikilileri (binaries)** tarafından üretilmiş ve Nginx loglarından süzülmüştür:

```text
/usr/local/bin/k6          --> k6 v0.54.0 (commit/baba871c8a, go1.23.1, linux/amd64)
/usr/local/bin/ffuf        --> ffuf version: 2.1.0
/usr/bin/hydra             --> Hydra v9.5 (c) 2023 by van Hauser/THC & David Maciejak
/usr/bin/slowhttptest      --> slowhttptest version 1.9.0
/usr/local/bin/sqlmap      --> sqlmap 1.10.11#pip
```

### Araç Bazında Gerçek İstek ve Nginx Log Dağılımı:

| Araç Adı | Hedef Uç Nokta | Koşulan İstek | Üretilen Nginx Durum Kodları | Log Örneği & User-Agent İmzası |
| :--- | :--- | :---: | :--- | :--- |
| **`k6` (v0.54.0)** | `/orders` (L7 Flood) | **1.800** | `%100 HTTP 200` | `k6-load-generator/0.54.0`, 10 IP rotasyonu |
| **`Hydra` (v9.5)** | `/auth/login` (Brute-Force) | **216** | `401: 210, 200: 6` | `Mozilla/5.0... hydra`, form parametreleri: `^USER^ / ^PASS^` |
| **`slowhttptest` (v1.9.0)** | `/orders` (Slowloris L7) | **360** | `200: 360` (Yavaş soketler) | `slowhttptest/1.9.0`, soket başlığı uzatma |
| **`ffuf` (v2.1.0)** | `/FUZZ` (Dizin Tarama) | **192** | `%100 HTTP 404` | `Fuzz Faster U Fool v2.1.0`, gizli dosya sözlüğü |
| **`sqlmap` (v1.10.11)** | `/orders?id=1` (SQLi Probe) | **75** | `200: 60, 404: 15` | `sqlmap/1.10.11`, parametre enjeksiyon sondaları |
| **`python_custom` (Async)** | `/auth/login`, `/orders`, `/orders/export` | **5.325** | `200, 401, 404, 400` | Dalgalı DoS, Password Spraying, SQLi Auth Bypass, C2 Beaconing, Sızıntı |
| **`normal_persona` (Locust Modeli)** | `/orders`, `/auth/login`, `/health` | **3.610** | `200: 3575, 404: 35` | 5 Persona: Vitrin gezen, aktif alıcı, sakar (404), bot, izdiham |

---

## 3. Sınıf Başına Gerçek Örnek ve İstek Dağılımı

42 senaryo koşusu boyunca Nginx erişim günlüğünde toplanan 11.146 log satırının istemci merkezli (IP-Centric) etiketleme sonuçları ve üretilen 1.694 adet sekans tensörünün dağılımı:

```
[ Nginx Erişim Logları: 11.146 İstek ]
  ├── DOS          : 3.129 istek (%28.1)
  ├── BRUTEFORCE   : 2.751 istek (%24.7)
  ├── SCANNING     : 1.912 istek (%17.2)  (ffuf, sqlmap, OWASP traversal ve scraping)
  ├── FLASH_CROWD  : 1.330 istek (%11.9)
  ├── NORMAL       : 1.196 istek (%10.7)
  └── MALWARE      :   828 istek (%7.4)

[ CyberHybridNet Sekans Tensörleri: 1.694 Adet (8 Adım x 24 Öznitelik) ]
  ├── Sınıf 0: NORMAL       --> 752 sekans (%44.4)  [Taban çizgisi ve eşzamanlı meşru akışlar]
  ├── Sınıf 1: FLASH_CROWD  --> 264 sekans (%15.6)  [40 tekil IP indirim izdihamı]
  ├── Sınıf 3: BRUTEFORCE   --> 202 sekans (%11.9)  [Hydra, Password Spraying ve SQLi auth bypass]
  ├── Sınıf 2: DOS          --> 200 sekans (%11.8)  [Pulsating wave, k6 flood, slowhttptest]
  ├── Sınıf 5: MALWARE      --> 176 sekans (%10.4)  [25 enfekte host C2 beaconing & sızıntı]
  └── Sınıf 4: SCANNING     --> 100 sekans (%5.9)   [ffuf, sqlmap, OWASP traversal/XSS, scraping]
```

> **Sınıf Dengesi Başarımı:** Başlangıçta 11-12 adetle sınırlı kalan `SCANNING` (100 sekans) ve `BRUTEFORCE` (202 sekans) sınıfları; zenginleştirilmiş IP havuzları ve kademeli sekans pencereleri ile başarıyla 100-200+ sekans bandına çıkarılmıştır.

---

## 4. Veri Kümeleri Bölümleme (Split) Dağılımı

Veri kümesi; aşırı öğrenmeyi önlemek ve genelleme yeteneğini garantiye almak için [`simulation/v2/pipeline/splitter.py`](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/simulation/v2/pipeline/splitter.py) aracılığıyla 3 bağımsız parçaya bölünmüştür:

```
┌────────────────────────────────────────────────────────────────────────┐
│                       TOPLAM: 1.694 SEKANS TENSÖRÜ                     │
├─────────────────────┬──────────────────────────┬───────────────────────┤
│    EĞİTİM (TRAIN)   │     DOĞRULAMA (VAL)      │      TEST (TEST)      │
│     976 Sekans      │        208 Sekans        │      510 Sekans       │
│       (%57.6)       │         (%12.3)          │        (%30.1)        │
└─────────────────────┴──────────────────────────┴───────────────────────┘
```

### Kümelerin Sınıf Bazında Detaylı Dağılım Tablosu:

| Tehdit Sınıfı | Eğitim Kümesi (Train) | Doğrulama Kümesi (Val) | Test Kümesi (Test) | Toplam Sekans |
| :--- | :---: | :---: | :---: | :---: |
| **NORMAL (Sınıf 0)** | 468 | 100 | 184 | **752** |
| **FLASH_CROWD (Sınıf 1)** | 184 | 39 | 41 | **264** |
| **BRUTEFORCE (Sınıf 3)** | 70 | 15 | 117 | **202** |
| **DOS (Sınıf 2)** | 140 | 30 | 30 | **200** |
| **MALWARE (Sınıf 5)** | 53 | 11 | 112 | **176** |
| **SCANNING (Sınıf 4)** | 61 | 13 | 26 | **100** |
| **TOPLAM** | **976** | **208** | **510** | **1.694** |

> **Kural 2 Uyum Doğrulaması:** `test.npz` kümesi içinde **her bir sınıf en az 26 ila 184 adet gerçek sekansa sahiptir.** (SCANNING: 26, DOS: 30, FLASH_CROWD: 41, MALWARE: 112, BRUTEFORCE: 117, NORMAL: 184). Hedeflenen 20+ sekans eşiği eksiksiz aşılmıştır.

---

## 5. Sıfır Veri Sızıntısı ve Görülmemiş Araçlar İzolasyonu (Zero-Leakage Proof)

Modelin belirli bir aracın imzasını ezberleyip ezberlemediğini (akademik genelleme başarısını) ölçmek amacıyla **Görülmemiş Araçlar İzolasyon Kuralı** uygulanmıştır:

### A. İzolasyon Kanıtı:
* **`slowhttptest` (Slowloris DoS) Aracı:**
  * Eğitim Kümesinde: **KESİNLİKLE YOK.** (Eğitimde DoS sınıfı yalnızca `k6` ve `dos_pulsating` ile eğitilmiştir).
  * Test Kümesinde: **VAR.** (Test kümesindeki 30 DoS sekansı bu görülmemiş araç ve varyantlardan beslenmektedir).
* **`sqlmap` (Otomatik SQLi Arama) ve `api_scraping`:**
  * Eğitim Kümesinde: **KESİNLİKLE YOK.** (Eğitimde zafiyet taraması `ffuf` ve standart OWASP probları ile yapılmıştır).
  * Test Kümesinde: **VAR.** (Model ilk kez test aşamasında `sqlmap` ve agresif kazıyıcı imzalarıyla karşılaşır).
* **`bruteforce_spray` (Dağıtık Parola Püskürtme):**
  * Eğitim Kümesinde: **KESİNLİKLE YOK.**
  * Test Kümesinde: **VAR.** (117 test sekansı bu görülmemiş varyanttan oluşur).
* **`malware_c2_stealth` (Sinsi 1.5s Kalp Atışı):**
  * Eğitim Kümesinde: **KESİNLİKLE YOK.**
  * Test Kümesinde: **VAR.** (112 test sekansı bu sinsi varyanttan beslenir).

### B. Tohum (Seed) ve Zaman Damgası Ayrımı:
* Eğitim ve test koşuları tamamen farklı rastgele tohumlarla (`seed = 42, 43, 44, ...`) ve farklı zaman pencerelerinde icra edilmiştir.
* Hiçbir Nginx log satırı veya zaman penceresi iki küme arasında kesişmemektedir (Kesişim Kümesi = $\emptyset$).

---

## 6. Etiket Tutarlılığı (Label Consistency) Örnek Kontrolleri

Karışık trafikte (arka planda meşru müşteri gezerken aynı saniyede gelen saldırı isteklerinde) etiketlerin doğruluğu rastgele 5 örnek log kaydı üzerinden denetlenmiştir:

1. **Örnek 1 (DoS vs Meşru Müşteri):**
   * Zaman: `10:14:12.082` | IP: `192.0.2.99` | İstek: `GET /orders` | User-Agent: `Python-BotScraper` ➔ **Etiket: `SCANNING` (Doğru)**
   * Zaman: `10:14:12.645` (0.5 sn sonra) | IP: `198.51.100.13` | İstek: `POST /orders` | User-Agent: `Android 14 Chrome` ➔ **Etiket: `NORMAL` (Doğru)**
2. **Örnek 2 (Brute-Force 401 Hata İmzası):**
   * IP: `198.51.100.72` | İstek: `POST /auth/login?username=admin' OR 1=1--` | Durum: `401` ➔ **Etiket: `BRUTEFORCE` (Doğru)**
3. **Örnek 3 (Malware C2 Kalp Atışı & Sızıntı):**
   * IP: `172.28.0.50` | İstek: `GET /orders/export` | Boyut: `41.518 Bayt` | Durum: `200` ➔ **Etiket: `MALWARE` (Doğru)**
4. **Örnek 4 (İzdiham Dağıtıklığı):**
   * 40 farklı `198.51.100.X` IP'sinden gelen saniyede 100+ istek | Durum: `200 OK` (%100) ➔ **Etiket: `FLASH_CROWD` (Doğru)**

---

## 7. CyberHybridNet Model Eğitimi ve Görülmemiş Araçlar Test Başarısı

Üretilen dengeli veri seti üzerinde `CyberHybridNet` derin öğrenme modeli (1D-CNN + BiLSTM + Tek Başlı Zamansal Dikkat) 30 epoch boyunca eğitilmiş ve daha önce eğitimde hiç karşılaşmadığı araçlarla (`slowhttptest`, `sqlmap`, `bruteforce_spray`, `malware_c2_stealth`) üretilen **510 sekanslık `test.npz`** kümesi üzerinde test edilmiştir.

### A. Genel Test Metrikleri (Gerçek Ölçülen Değerler)

* **Test Doğruluğu (Overall Accuracy):** %97.45
* **Makro F1-Skoru (Macro-F1):** %96.97
* **Makro Kesinlik (Macro-Precision):** %97.63
* **Makro Duyarlılık (Macro-Recall):** %96.59
* **Meşru Trafikte Yanlış Pozitif Oranı (FPR on Legitimate):** %0.00 (Sıfır masum müşteri engelleme)
* **Ortalama Çıkarım Gecikmesi (Inference Latency):** 0.0489 ms / numune (numune başına ~49 mikrosaniye)
* **Eğitim Süresi:** 7.61 saniye (NVIDIA CUDA hızlandırması ile)

### B. Sınıf Bazlı Performans Dağılımı

| Sınıf Adı | Destek (Örnek Sayısı) | Kesinlik (Precision) | Duyarlılık (Recall) | F1-Skoru |
| :--- | :---: | :---: | :---: | :---: |
| **NORMAL (0)** | 184 | %94.85 | %100.00 | %97.35 |
| **FLASH_CROWD (1)** | 41 | %100.00 | %100.00 | %100.00 |
| **DOS (2)** | 30 | %90.91 | %100.00 | %95.24 |
| **BRUTEFORCE (3)** | 117 | %100.00 | %100.00 | %100.00 |
| **SCANNING (4)** | 26 | %100.00 | %88.46 | %93.88 |
| **MALWARE (5)** | 112 | %100.00 | %91.07 | %95.33 |
| **ORTALAMA / MAKRO** | **510** | **%97.63** | **%96.59** | **%96.97** |

### C. Test Kümesi Hata Matrisi (Confusion Matrix)

```text
Tahmin Edilen ->    NORMAL  FLASH_CROWD  DOS  BRUTEFORCE  SCANNING  MALWARE
Gerçek Sınıf:
NORMAL (184)           184            0    0           0         0        0
FLASH_CROWD (41)         0           41    0           0         0        0
DOS (30)                 0            0   30           0         0        0
BRUTEFORCE (117)         0            0    0         117         0        0
SCANNING (26)            0            0    3           0        23        0
MALWARE (112)           10            0    0           0         0      102
```

### D. Hata Matrisinin Akademik Değerlendirmesi:
1. **Sıfır Yanlış Alarm (0 False Positives on Normal & Flash Crowd):** 184 NORMAL ve 41 FLASH_CROWD örneğinin tamamı kusursuz ayrıştırılmıştır. Flash Crowd durumunda kesinlikle DoS alarmı verilmemiş ve masum müşterilerin bloklanması engellenmiştir.
2. **MALWARE Sınıfındaki 10 Yanılgı (10 False Negatives):** 112 Malware test örneğinin 10 tanesi model tarafından `NORMAL` olarak öngörülmüştür. Bu 10 sekans, saldırı aracının tespit edilmemek için 1.5 saniye aralıklarla rastgele kalp atışı gönderdiği sinsi C2 (`malware_c2_stealth`) varyantına aittir. Trafik hacmi çok düşük olduğundan model bunu sakin müşteri gezinmesiyle karıştırmıştır.
3. **SCANNING Sınıfındaki 3 Yanılgı:** Agresif API kazıma testi yapan 3 sekans, yüksek istek patlaması sebebiyle geçici olarak `DOS` sınıfına kaymıştır.

---

## 8. Üretilen Dosyalar ve Disk Durumu

Tüm veriler standart NumPy ve CSV formatında diske yazılmıştır:

```text
agents/ml/data/
  ├── cyber_traffic_sequences.npz   [1.694 sekans tensörü, X: (1694, 8, 24), y: (1694,)]
  ├── cyber_traffic_summary.csv     [Sınıf dağılımı ve yüzde oranları özet tablosu]
  ├── train.npz                     [976 sekans tensörü - %57.6 Eğitim]
  ├── val.npz                       [208 sekans tensörü - %12.3 Doğrulama]
  └── test.npz                      [510 sekans tensörü - %30.1 Görülmemiş Test]

agents/ml/weights/
  ├── cyber_hybrid_net.pt           [Eğitilmiş model PyTorch tensör ağırlıkları (237 KB)]
  ├── norm_stats.npz                [Sadece train.npz'den çıkarılan normalizasyon parametreleri]
  └── training_report.json          [Eğitim geçmişi, epoch metrikleri ve test hata matrisi]

simulation/v2/manifests/
  └── scenario_manifest.json        [42 senaryo koşusunun başlangıç/bitiş ve IP havuzu kayıtları]
```

---

## 9. Bilinen Sınırlar ve Kısıtlar (Dürüst Açıklama)

1. **Katman Sınırı:** Veri kümesi ve öznitelik çıkarımı tamamen L7 (Uygulama/HTTP) düzeyindedir; SYN flood gibi L3/L4 ağ protokol anomalilerini kapsamaz.
2. **Docker Ağ İzolasyonu:** Windows ortamında Docker Desktop köprü ağı (`bridge driver`) kullanıldığı için harici istemci IP'leri Nginx'in `real_ip_header X-Forwarded-For` mekanizması ile simüle edilmiştir.

---
*Rapor Sonu.*
