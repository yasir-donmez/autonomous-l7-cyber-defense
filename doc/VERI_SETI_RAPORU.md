# L7 Siber Savunma Veri Kümesi Üretim ve Doğrulama Raporu

> **Üretim Ortamı:** 5 izole Docker konteyneri (`nginx-gateway`, `auth-service`, `order-service`, `payment-service`, `cyber-simulation`), 2 tam tur (`rounds = 2`, senaryo başına `24s`), `defense-agent` veri toplama süresince pasif.  
> **Kayıtlı Toplam Ham Ağ Geçidi Logu:** `35.177` JSON satırı (`34.996` eşleşen etiketli log; eşleşmeyen `181` artık satır veri kirliliğini önlemek için dışlandı).  
> **Veri Kapsamı Güncellemesi (Seçenek A — Simetrik Çapraz-Araç Genelleme):** İlk üretimde eğitim setinde hiç HTTP `408` örneği bulunmaması, `BRUTE_FORCE` eğitiminin dar hız bandında kalması ve `L7_DOS` içinde tek-kaynak `POST` flood'un az temsil edilmesi nedeniyle; Hold-Out test senaryolarına **dokunulmadan** yalnızca eğitim tarafına `dos_slowloris_python` senaryosu eklendi, `dos_http_flood_single` tekrar sayısı artırıldı ve `bruteforce_credential_stuffing` ile `c2_beaconing_exfil` hız/periyot çeşitliliği genişletildi.

---

## 1. Gerçek Araç ve Senaryo Bazlı Trafik Üretimi

Tüm veriler sentetik rastgele sayılarla değil, Docker ağındaki gerçek Ağ Geçidi ve FastAPI mikroservisleri üzerinden akan gerçek HTTP isteklerinden üretilmiştir. 5 endüstri standardı güvenlik/yük aracı (`k6`, `hydra`, `ffuf`, `slowhttptest`, `sqlmap`) sıfır hata (`errors = 0`, `return_code = 0`) ile koşmuştur.

| # | Senaryo Adı | Sınıf | Motor / Araç | Aktif IP | Etiketlenen Ağ Geçidi Logu | Rol / Veri Bölme |
|---|---|---|---|---:|---:|---|
| 1 | `normal_ecommerce` | `NORMAL` | Python (`normal_traffic.py`) | 45 | 455 | Train / Val / Test *(Grup)* |
| 2 | *(Eşzamanlı Arka Plan)* | `NORMAL` | Python (`normal_traffic.py`) | 45 | 5.140 | Train / Val / Test *(Grup)* |
| 3 | `flash_crowd_campaign` | `FLASH_CROWD` | Python (`normal_traffic.py`) | 35 | 3.232 | Train / Val / Test *(Grup)* |
| 4 | `dos_http_flood_single` *(×6 tek IP)* | `L7_DOS` | Python (`python_custom`) | 6 | 12.296 | Train / Val / Test *(Grup)* |
| 5 | `ddos_http_flood_k6` | `L7_DOS` | **`k6 v0.54.0`** | 8 | 4.745 | Train / Val / Test *(Grup)* |
| 6 | `dos_slowloris_python` | `L7_DOS` | Python (`python_custom`) | 6 | 288 | Train / Val / Test *(Grup)* |
| 7 | `dos_slowloris_slowhttptest` *(×2)* | `L7_DOS` | **`slowhttptest`** | 1 | 500 | **Hold-Out Test (Görülmemiş Araç)** |
| 8 | `bruteforce_dictionary_hydra` | `BRUTE_FORCE` | **`THC-Hydra v9.5`** | 6 | 1.080 | Train / Val / Test *(Grup)* |
| 9 | `bruteforce_credential_stuffing` | `BRUTE_FORCE` | Python (`python_custom`) | 10 | 1.090 | Train / Val / Test *(Grup)* |
| 10 | `bruteforce_password_spray` | `BRUTE_FORCE` | Python (`python_custom`) | 8 | 383 | **Hold-Out Test (Görülmemiş Varyant)** |
| 11 | `scan_directory_ffuf` | `WEB_SCAN` | **`ffuf v2.1.0`** | 6 | 2.160 | Train / Val / Test *(Grup)* |
| 12 | `scan_owasp_probes` | `WEB_SCAN` | Python (`python_custom`) | 10 | 1.119 | Train / Val / Test *(Grup)* |
| 13 | `scan_sqli_sqlmap` | `WEB_SCAN` | **`sqlmap`** | 4 | 1.492 | **Hold-Out Test (Görülmemiş Araç)** |
| 14 | `c2_beaconing_exfil` | `C2_EXFIL` | Python (`python_custom`) | 14 | 774 | Train / Val / Test *(Grup)* |
| 15 | `c2_stealth_exfil` | `C2_EXFIL` | Python (`python_custom`) | 8 | 242 | **Hold-Out Test (Görülmemiş Periyot)** |
| **Toplam** | **14 Senaryo + Eşzamanlı Arka Plan** | **6 Sınıf** | **5 Gerçek Araç + Python** | — | **34.996** | — |

---

## 2. Ham ve Grup-Dengeli Sekans Dağılımı (`[N, 8, 24]`)

Arka planda sürekli akan `NORMAL` trafiğin oluşturduğu doğal sınıf dengesizliğini gidermek için `DatasetBuilder.balance_by_group()` uygulanmıştır. Bu işlem **hiçbir sentetik örnek üretmeden** ve **hiçbir oturum grubunu bölmeden**, yalnızca saldırı sınıflarının medyan sekans sayısının `1.35×` üst sınırına göre tam grupları seçer:

| Sınıf İndeksi | Sınıf Adı | Ham Sekans Sayısı | Dengeli Sekans Sayısı | Dengeli Oran |
|---:|---|---:|---:|---:|
| `0` | `NORMAL` | 2.389 | **413** | %19.94 |
| `1` | `FLASH_CROWD` | 575 | **420** | %20.28 |
| `2` | `L7_DOS` | 326 | **326** | %15.74 |
| `3` | `BRUTE_FORCE` | 284 | **284** | %13.71 |
| `4` | `WEB_SCAN` | 284 | **284** | %13.71 |
| `5` | `C2_EXFIL` | 344 | **344** | %16.61 |
| **Toplam** | — | **4.202** | **2.071** | **%100.00** |

---

## 3. Eğitim, Doğrulama ve Hold-Out Test Ayrımı (Sıfır Grup Sızıntısı)

`DatasetSplitter` ile iki katmanlı **Katmanlı Grup Bölmesi (Stratified Group Split)** uygulanmıştır:
* **Sıfır Grup Sızıntısı (`Zero Group Leakage`):** `train`, `val` ve `test` kümelerindeki `(scenario|run_id|ip)` grup kimlikleri **matematiksel olarak tamamen ayrıktır** (`train ∩ val = ∅`, `train ∩ test = ∅`, `val ∩ test = ∅`).
* **Görülmemiş Araç/Varyant Testi:** 4 saldırı senaryosu (`dos_slowloris_slowhttptest`, `bruteforce_password_spray`, `scan_sqli_sqlmap`, `c2_stealth_exfil`) eğitim ve doğrulamadan %100 izole edilerek (`train` ve `val` içinde `0` örnek) yalnızca `test.npz` içine konmuştur.

| Küme | Sekans | Oran | Tekil Grup | `NORMAL` | `FLASH_CROWD` | `L7_DOS` | `BRUTE_FORCE` | `WEB_SCAN` | `C2_EXFIL` |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **`train.npz`** | **1.362** | %65.8 | 289 | 298 | 284 | 252 | 142 | 194 | 192 |
| **`val.npz`** | **262** | %12.7 | 58 | 61 | 68 | 44 | 19 | 38 | 32 |
| **`test.npz`** | **447** | %21.6 | 82 | 54 | 68 | 30 | 123 | 52 | 120 |
| **Toplam** | **2.071** | **%100** | **429** | **413** | **420** | **326** | **284** | **284** | **344** |

### `test.npz` Senaryo Kırılımı
| Senaryo | Sınıf | Sekans | Durum |
|---|---|---:|---|
| `dos_slowloris_slowhttptest` | `L7_DOS` | 30 | **Hold-Out (Görülmemiş Araç: `slowhttptest`)** |
| `bruteforce_password_spray` | `BRUTE_FORCE` | 123 | **Hold-Out (Görülmemiş Varyant: Low-and-Slow Spray)** |
| `scan_sqli_sqlmap` | `WEB_SCAN` | 52 | **Hold-Out (Görülmemiş Araç: `sqlmap`)** |
| `c2_stealth_exfil` | `C2_EXFIL` | 120 | **Hold-Out (Görülmemiş Periyot: `1.6s` C2)** |
| `normal_ecommerce` + `normal_background` | `NORMAL` | 54 | Grup-izole in-distribution test |
| `flash_crowd_campaign` | `FLASH_CROWD` | 68 | Grup-izole in-distribution test |

---

## 4. Sınıf Bazlı Gerçek Öznitelik Profili (Son Adım Ortalamaları)

Üretilen veri kümesinin hem fiziksel gerçekçiliği hem de sınıflar arası ayrışabilirliği aşağıda doğrudan tensör değerlerinden (`[2071, 8, 24]`) ölçülmüştür:

| Sınıf | `req_rate` | `2xx` | `401` | `408` | `404` | `beacon_score` | `cv` | `avg_bytes_sent` | `avg_latency` | `global_ip_share` | `sqli` | `xss` | `traversal` |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `NORMAL` | 0.56 | 0.956 | 0.014 | 0.000 | 0.030 | 0.002 | 0.459 | 845 B | 0.003s | 0.052 | 0.000 | 0.000 | 0.000 |
| `FLASH_CROWD` | 1.69 | 0.971 | 0.001 | 0.000 | 0.028 | 0.000 | 0.945 | 798 B | 0.003s | 0.030 | 0.000 | 0.000 | 0.000 |
| `L7_DOS` | **17.07** | 0.690 | 0.000 | **0.310** | 0.000 | 0.018 | 1.267 | 666 B | **1.551s** | **0.373** | 0.000 | 0.000 | 0.000 |
| `BRUTE_FORCE` | 2.51 | 0.000 | **1.000** | 0.000 | 0.000 | 0.184 | 0.229 | 196 B | 0.006s | 0.080 | 0.000 | 0.000 | 0.000 |
| `WEB_SCAN` | 5.00 | 0.331 | 0.116 | 0.000 | **0.552** | 0.037 | 0.217 | 596 B | 0.006s | 0.121 | **0.634** | **0.342** | **0.122** |
| `C2_EXFIL` | 0.92 | 1.000 | 0.000 | 0.000 | 0.000 | **0.906** | **0.016** | **13.079 B** | 0.002s | 0.054 | 0.000 | 0.000 | 0.000 |

### Öne Çıkan Gerçekçilik Bulguları
* **`NORMAL`:** Nadir insan yazım hatası (`%1.4` `401`) ve kırık link (`%3.0` `404`) içerir; `sqli = 0.000`, `beacon_score = 0.002`.
* **`FLASH_CROWD`:** Yüksek insan varış varyansı (`cv = 0.945`) ve çok düşük tekil IP payı (`%3.0`) ile dağıtık meşru izdihamı gerçekçi biçimde yansıtır.
* **`L7_DOS`:** Yüksek istek hızı (`17.07 req/s`), yüksek tekil kaynak payı (`%37.3`) ve hem eğitim (`dos_slowloris_python`) hem hold-out (`slowhttptest`) kaynaklı `408 Timeout` (`%31.0`, `avg_latency = 1.551s`) sinyali taşır.
* **`BRUTE_FORCE`:** Saf kimlik doğrulama saldırısıdır (`%100` `401`, `sqli = 0.000`) ve 3 kademeli hız profiliyle (`0.33–28.67 req/s`) hız kısayolunu engeller.
* **`WEB_SCAN`:** Yüksek `404` keşif oranı (`%55.2`) ile SQLi (`0.634`), XSS (`0.342`) ve Path Traversal (`0.122`) imzalarını birleştirir.
* **`C2_EXFIL`:** URL'de sahte anahtar kelime olmamasına rağmen kayan `24s` pencerede çok düşük zamanlama varyansı (`cv = 0.016`, `beacon_score = 0.906`) ve `/orders/export` kaynaklı `13.1 KB` ortalama yanıt boyutu ile net biçimde ayrışır.
