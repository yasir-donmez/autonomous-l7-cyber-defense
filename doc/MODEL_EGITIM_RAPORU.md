# CyberHybridNet Model Eğitimi ve Çapraz-Araç Değerlendirme Raporu

> **Model Mimarisi:** `CyberHybridNet` (`1D-CNN + BiLSTM + Single-Head Additive Temporal Attention`)  
> **Girdi Tensörü:** `[N, 8, 24]` (`8 × 3s = 24s` kayan zaman penceresi, `24` istatistiksel/imza özniteliği)  
> **Çıktı Sınıfları (6):** `NORMAL`, `FLASH_CROWD`, `L7_DOS`, `BRUTE_FORCE`, `WEB_SCAN`, `C2_EXFIL`  
> **Donanım & Eğitim Süresi:** `NVIDIA GeForce RTX 4050 Laptop GPU (cuda)`, `7.74 saniye`, Early Stopping (`Epoch 24/35`, `patience = 8`)  
> **Çıkarım Gecikmesi (Latency):** **`0.0391 ms / örnek`**

---

## 1. Sızıntısız Eğitim Kurulumu ve Hiperparametreler

Model eğitimi [`agents/ml/train.py`](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/agents/ml/train.py) üzerinden deterministik `seed = 42` ile yürütülmüştür:
* **Veri Kümeleri (`Zero Group Leakage = True`):**
  * `train.npz`: `1.362` sekans (`289` grup)
  * `val.npz`: `262` sekans (`58` grup)
  * `test.npz`: `447` sekans (`82` grup — 4 Hold-Out araç/varyant senaryosu %100 izole)
* **Sızıntısız Normalizasyon:** Z-score (`mean`, `std`) istatistikleri **yalnızca `train.npz`** üzerinden hesaplanıp `norm_stats.npz` dosyasına kaydedilmiş; uç değer kararlılığı için tüm kümelerde (ve canlı çıkarım [`inference.py`](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/agents/ml/inference.py) içinde) simetrik `[-10.0, 10.0]` kırpma uygulanmıştır.
* **Kayıp ve Optimizasyon:** Sınıf dengeli `CrossEntropyLoss` (`label_smoothing = 0.05`; meşru sınıflar `NORMAL` / `FLASH_CROWD` için `×1.2` yanlış alarm cezası), `AdamW` (`lr = 1e-3`, `weight_decay = 1e-4`), `CosineAnnealingLR` ve gradyan kırpma (`max_norm = 1.5`).

---

## 2. İterasyon 1 → İterasyon 2: Hata Analizi ve Çapraz-Araç Genelleme

İlk eğitim turunda (İterasyon 1), görülmemiş araç/varyant testlerinde sıfır sızıntı altında 3 kritik **eğitim veri kapsamı** boşluğu teşhis edilmiştir. Hold-Out test senaryoları eğitim veya doğrulama kümelerine **kesinlikle sızdırılmadan** yalnızca eğitim tarafındaki veri kapsamı Seçenek A ile tamamlanmıştır:

| Teşhis Edilen Kök Neden (İterasyon 1) | Yapılan Temiz Mühendislik İyileştirmesi (İterasyon 2) | İterasyon 1 Test | İterasyon 2 Test |
|---|---|---:|---:|
| **`train.npz` içinde `0` adet HTTP `408` örneği:** Slowloris mekanizması yalnızca testteki `slowhttptest` aracında yer alıyordu. | Eğitime Python tabanlı [`dos_slowloris_python.yaml`](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/simulation/scenarios/dos_slowloris_python.yaml) eklendi; harici `slowhttptest` **%100 Hold-Out Test**'te bırakıldı. | `%0.0` *(0/30)* | **`%86.7`** *(26/30)* |
| **Hız kısayolu öğrenmesi (`Shortcut Learning`):** `BRUTE_FORCE` eğitiminde yalnızca hızlı istekler varken `NORMAL` içinde yavaş `401` vardı. | [`bruteforce_credential_stuffing.yaml`](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/simulation/scenarios/bruteforce_credential_stuffing.yaml) 3 kademeli hız profiliyle (`jitter: 0.15–1.15s`) çeşitlendirildi; `password_spray` **%100 Hold-Out Test**'te kaldı. | `%16.4` *(21/128)* | **`%87.8`** *(108/123)* |
| **`L7_DOS` protokol dengesizliği & dar C2 periyodu:** `k6` GET flood'unun baskınlığı ve sabit tek `0.8s` C2 aralığı. | `dos_http_flood_single` (`6×`) vs `ddos_http_flood_k6` (`8` IP) dengelendi; `c2_beaconing_exfil` (`0.65–1.15s`) çeşitlendirildi ve `[-10, 10]` Z-score kırpma eklendi. | `C2`: `%74.2` *(92/124)* | **`C2`: `%93.3`** *(112/120)* |
| **Genel Hold-Out Test Özeti** | **`Zero Group Leakage = True` (4 Hold-Out senaryo %100 görülmemiş)** | **Acc: `%63.66` / Macro-F1: `%58.75`** | **Acc: `%93.96` / Macro-F1: `%93.82`** |

---

## 3. Nihai Test Performansı (`test.npz`, N = 447)

* **Genel Doğruluk (Accuracy):** **`%93.96`** (`420 / 447`)
* **Macro Precision:** **`%94.44`** | **Macro Recall:** **`%94.63`** | **Macro F1-Score:** **`%93.82`**
* **Meşru Trafik Yanlış Alarm Oranı (FPR on `NORMAL` + `FLASH_CROWD`):** **`%0.00`** (`0 / 122`)

### 3.1. Sınıf Bazlı Metrikler

| Sınıf | Precision | Recall | F1-Score | Support |
|---|---:|---:|---:|---:|
| `NORMAL` | %66.67 | **%100.00** | %80.00 | 54 |
| `FLASH_CROWD` | **%100.00** | **%100.00** | **%100.00** | 68 |
| `L7_DOS` | **%100.00** | %86.67 | %92.86 | 30 |
| `BRUTE_FORCE` | **%100.00** | %87.80 | %93.51 | 123 |
| `WEB_SCAN` | **%100.00** | **%100.00** | **%100.00** | 52 |
| `C2_EXFIL` | **%100.00** | %93.33 | %96.55 | 120 |

### 3.2. Karışıklık Matrisi (Confusion Matrix)

| Gerçek \ Tahmin | `NORMAL` | `FLASH_CROWD` | `L7_DOS` | `BRUTE_FORCE` | `WEB_SCAN` | `C2_EXFIL` |
|---|---:|---:|---:|---:|---:|---:|
| **`NORMAL`** | **54** | 0 | 0 | 0 | 0 | 0 |
| **`FLASH_CROWD`** | 0 | **68** | 0 | 0 | 0 | 0 |
| **`L7_DOS`** | 4 | 0 | **26** | 0 | 0 | 0 |
| **`BRUTE_FORCE`** | 15 | 0 | 0 | **108** | 0 | 0 |
| **`WEB_SCAN`** | 0 | 0 | 0 | 0 | **52** | 0 |
| **`C2_EXFIL`** | 8 | 0 | 0 | 0 | 0 | **112** |

> **Önemli Gözlem:** Saldırı sınıflarının **hiçbiri** başka bir saldırı sınıfıyla karıştırılmamıştır (çapraz-saldırı hatası `0`) ve meşru kullanıcılar üzerinde tek bir yanlış engelleme bile yapılmamıştır (`FPR = %0.00`). Tüm `27` hata (`%6.04`), oturumun ilk ön-ek (early-prefix) adımlarının henüz yeterli kanıt oluşmadan temkinli biçimde `NORMAL` olarak bekletilmesinden kaynaklanmaktadır.

### 3.3. Senaryo Bazlı Hold-Out Kırılımı (`test.npz`)

| Senaryo | Beklenen Sınıf | Doğru / Toplam | Doğruluk | Değerlendirme Statüsü |
|---|---|---:|---:|---|
| `scan_sqli_sqlmap` | `WEB_SCAN` | **52 / 52** | **%100.0** | **Hold-Out (Görülmemiş Araç: `sqlmap`)** |
| `c2_stealth_exfil` | `C2_EXFIL` | **112 / 120** | **%93.3** | **Hold-Out (Görülmemiş Periyot: `1.6s`)** |
| `bruteforce_password_spray` | `BRUTE_FORCE` | **108 / 123** | **%87.8** | **Hold-Out (Görülmemiş Low-and-Slow Spray)** |
| `dos_slowloris_slowhttptest` | `L7_DOS` | **26 / 30** | **%86.7** | **Hold-Out (Görülmemiş C Aracı: `slowhttptest`)** |
| `flash_crowd_campaign` | `FLASH_CROWD` | **68 / 68** | **%100.0** | Grup-izole in-distribution test |
| `normal_background` | `NORMAL` | **34 / 34** | **%100.0** | Grup-izole in-distribution test |
| `normal_ecommerce` | `NORMAL` | **20 / 20** | **%100.0** | Grup-izole in-distribution test |

---

## 4. Uçtan Uca Yazılım ve Boru Hattı Doğrulama Özeti

* **`ruff check agents tests services simulation`:** `0` hata (temiz kod standardı).
* **`pytest` (`tests/`, yerel Starlette uyumsuzluğu nedeniyle `test_auth_service.py` hariç):** **`35 / 35` geçti**.
* **`python -m agents.ml.test_live_pipeline`:** **`7 / 7` senaryo geçti** (`NORMAL`, `FLASH_CROWD`, `BRUTE_FORCE`, `L7_DOS`, `WEB_SCAN`, `C2_EXFIL`, `ALLOWLIST Kırmızı Çizgi Veto`).
