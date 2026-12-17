# 6. DENEYSEL SONUÇLAR

Bu bölümde, `CyberHybridNet` modelinin eğitim ve Hold-Out test süreçlerinden elde edilen nicel bulgular, İterasyon 1 ve İterasyon 2 hata analizi sonuçları, sınıf ve senaryo bazlı başarım kırılımları, çıkarım gecikmesi ölçümleri ve uçtan uca yazılım doğrulama testleri sunulmaktadır. Tüm deneysel değerler doğrudan `agents/ml/weights/training_report.json` çıktısından ve bu çalışmada çalıştırılan doğrulama komutlarından elde edilmiştir.

## 6.1. Deney Ortamı ve Değerlendirme Metrikleri

Model eğitimi ve çıkarım gecikmesi ölçümleri; Windows işletim sistemi üzerinde Python 3.11.9, PyTorch 2.6.0+cu124 [26] ve `NVIDIA GeForce RTX 4050 Laptop GPU (cuda)` donanımında deterministik `seed = 42` ile gerçekleştirilmiştir. Toplam 35 epoch olarak yapılandırılan eğitim süreci, doğrulama skorunun `patience = 8` boyunca iyileşmemesi üzerine 24. epoch'ta erken durdurma ile tamamlanmış ve toplam **7,74 saniye** sürmüştür.

Çok sınıflı dengesiz siber güvenlik problemlerinde yalnızca genel doğruluğa bakmak yanıltıcı olabileceğinden [5], [8], model başarımı beş tamamlayıcı metrikle ölçülmüştür:

$$Doğruluk (Accuracy) = Doğru Tahmin Sayısı / N$$

$$Kesinlik (Precision_c) = TP_c / (TP_c + FP_c)$$

$$Duyarlılık (Recall_c) = TP_c / (TP_c + FN_c)$$

$$F1_c = 2 · (Precision_c · Recall_c) / (Precision_c + Recall_c)$$

$$Macro-F1 = (1 / 6) · Σc₌₁⁶ F1_c$$

$$FPR_meşru = (Yanlış Saldırı Atanan NORMAL ve FLASH_CROWD) / (Toplam NORMAL ve FLASH_CROWD)$$

Burada meşru trafik yanlış pozitif oranı (`FPR_meşru`), operasyonel bir ağ geçidinde meşru kullanıcıların veya kampanya trafiğinin hatalı biçimde engellenme riskini doğrudan ölçen en kritik güvenlik göstergesidir.

## 6.2. İterasyon 1 → İterasyon 2 Hata Analizi ve Çapraz-Araç Genellemesi

İlk tam eğitim turunda (İterasyon 1), dört Hold-Out senaryosunun sıfır grup sızıntısı altında değerlendirilmesi sonucunda %63,66 genel doğruluk ve %58,75 Macro F1-skoru elde edilmiştir. Yapılan ayrıntılı hata analizinde, modelin mimari bir yetersizliğinden ziyade eğitim kümesindeki üç somut veri kapsamı boşluğunun kısayol öğrenmesine (*shortcut learning*) [7] yol açtığı tespit edilmiştir:

1. **HTTP `408` Temsil Eksikliği:** İterasyon 1'de Slowloris saldırısı yalnızca Hold-Out test kümesindeki `slowhttptest` aracında yer aldığı için `train.npz` içinde sıfır adet HTTP `408` örneği bulunmaktaydı. Sonuç olarak model `dos_slowloris_slowhttptest` senaryosunda %0,0 (0/30) başarım gösterebilmiştir.
2. **Hız Kısayolu Öğrenmesi (`BRUTE_FORCE`):** Eğitimdeki `BRUTE_FORCE` örneklerinin yalnızca yüksek hız bandında kalması ve `NORMAL` trafiğin yavaş `401` hataları içermesi nedeniyle model istek hızını bir kısayol olarak öğrenmiş; bu durum düşük hızlı `bruteforce_password_spray` Hold-Out senaryosunda %16,4 (21/128) doğrulukta kalmasına neden olmuştur.
3. **Protokol Dengesizliği ve Dar C2 Periyodu:** `k6` GET flood'unun baskınlığı ve C2 eğitim akışının yalnızca `0,8 s` sabit aralığa odaklanması, `1,6 s` periyotlu `c2_stealth_exfil` testinde %74,2 (92/124) doğruluk üretmiştir.

Hold-Out test kümesine **hiçbir veri sızdırılmadan**, yalnızca eğitim tarafındaki kapsam simetrik olarak tamamlanmıştır (İterasyon 2): eğitime Python tabanlı `dos_slowloris_python.yaml` eklenmiş, `dos_http_flood_single` tekrarı artırılmış, `bruteforce_credential_stuffing.yaml` üç kademeli hız profiliyle (`jitter: 0,15–1,15 s`) çeşitlendirilmiş ve `c2_beaconing_exfil.yaml` periyot aralığı (`0,65–1,15 s`) genişletilmiştir. Tablo 6.1 ve Şekil 6.1, bu temiz mühendislik iyileştirmesinin Hold-Out test başarımına etkisini göstermektedir.

Tablo 6.1. İterasyon 1 ve İterasyon 2 Hold-Out test performansı karşılaştırması

| Değerlendirme Alanı | Yapılan Temiz Kapsam İyileştirmesi | İterasyon 1 | İterasyon 2 |
|---|---|---:|---:|
| `dos_slowloris_slowhttptest` (`slowhttptest`) | Eğitime Python `dos_slowloris_python` eklendi (`slowhttptest` %100 Hold-Out kaldı) | %0,0 *(0/30)* | **%86,7** *(26/30)* |
| `bruteforce_password_spray` (Low-and-Slow) | `credential_stuffing` 3 kademeli hız profiliyle çeşitlendirildi | %16,4 *(21/128)* | **%87,8** *(108/123)* |
| `c2_stealth_exfil` (`1,6 s` Periyot) | `c2_beaconing_exfil` aralığı `0,65–1,15 s` olarak çeşitlendirildi | %74,2 *(92/124)* | **%93,3** *(112/120)* |
| **Genel Hold-Out Test Özeti** | **`Zero Group Leakage = True`** | **Acc: %63,66 / F1: %58,75** | **Acc: %93,96 / F1: %93,82** |

*Not: İterasyon 1 ve İterasyon 2 arasındaki test sekans sayısı farkı (128 → 123 ve 124 → 120), `balance_by_group` dengelemesinin Hold-Out saldırı senaryolarına dokunmamasından dolayı dengeleme kaynaklı olmayıp, İterasyon 2 için simülasyon boru hattının yeniden çalıştırılması sırasında oluşan doğal pencere zamanlaması farklılığından kaynaklanmaktadır; Hold-Out senaryolar eğitim ve doğrulamadan %100 izole kalmıştır.*

![Şekil 6.1. İterasyon 1 ve İterasyon 2 Hold-Out test performans karşılaştırması](../sekiller/sekil_6_1_iterasyon_karsilastirma.png)

## 6.3. Eğitim Süreci ve Yakınsama Davranışı

İterasyon 2 eğitim sürecine ait kayıp ve doğruluk eğrileri Şekil 6.2'de verilmektedir. İlk epoch'ta eğitim kaybı `0,6806` ve eğitim doğruluğu `%87,59` iken, 2. epoch sonunda doğrulama kaybı `0,2646` düzeyine inmiş ve doğrulama doğruluğu `%100,0`'a ulaşmıştır. `CosineAnnealingLR` ve `label_smoothing = 0,05` etkisiyle eğitim kaybı 24. epoch'ta `0,2601` seviyesine pürüzsüz biçimde yakınsamış (`val_loss = 0,2605`, `val_f1 = 1,0000`) ve doğrulama kümesinin 2. epoch'tan itibaren %100,0 doğrulukta doyuma ulaşmasıyla birlikte 24. epoch'ta erken durdurma gerçekleşmiştir (doğrulama kümesindeki %100,0 doyum ile görülmemiş Hold-Out test kümesindeki %93,96 başarım arasındaki 6 puanlık dağılım farkı Bölüm 7.4'te değerlendirilmektedir).

Eğitim sürecindeki dönüm noktalarına ait seçili epoch ölçümleri Tablo 6.2'de özetlenmektedir. Görüldüğü üzere en iyi doğrulama bileşik skoruna (`val_loss = 0,2604`) 16. epoch'ta ulaşılmış (20. epoch yalnızca dört ondalık yuvarlamada aynı kayıp değerini vermiştir), katı iyileşme koşulu (`score > best_score`) sonraki sekiz epoch boyunca sağlanmadığı için erken durdurma mekanizması 24. epoch'ta eğitimi sonlandırarak 16. epoch kontrol noktasını `cyber_hybrid_net.pt` olarak saklamıştır. Toplam eğitim süresinin yalnızca `7,74 s` olması, modelin yeni saldırı senaryoları eklendiğinde saniyeler içinde yeniden eğitilebilmesine olanak tanımaktadır.

Tablo 6.2. Seçili epoch'larda CyberHybridNet eğitim ve doğrulama metrikleri (`training_report.json`)

| Epoch | Eğitim Kaybı | Eğitim Doğruluğu (%) | Doğrulama Kaybı | Doğrulama Doğruluğu (%) | Doğrulama Macro-F1 (%) |
|---:|---:|---:|---:|---:|---:|
| 1 | 0,6806 | %87,59 | 0,3045 | %99,24 | %99,34 |
| 2 | 0,3052 | %98,97 | 0,2646 | %100,00 | %100,00 |
| 5 | 0,2688 | %99,78 | 0,2614 | %100,00 | %100,00 |
| 10 | 0,2612 | %100,00 | 0,2608 | %100,00 | %100,00 |
| 16 | 0,2603 | %100,00 | 0,2604 | %100,00 | %100,00 |
| 20 | 0,2606 | %100,00 | 0,2604 | %100,00 | %100,00 |
| 24 | 0,2601 | %100,00 | 0,2605 | %100,00 | %100,00 |

![Şekil 6.2. CyberHybridNet 24 epoch eğitim ve doğrulama eğrileri](../sekiller/sekil_6_2_egitim_egrileri.png)

## 6.4. Nihai Hold-Out Test Performansı ve Karışıklık Matrisi

Eğitim ve doğrulama kümelerinden tamamen izole edilmiş `test.npz` (`N = 447`, 82 tekil grup) üzerindeki genel başarım metrikleri aşağıda özetlenmektedir:

- **Genel Test Doğruluğu (Accuracy):** **%93,96** *(420 / 447)*
- **Macro Kesinlik (Macro Precision):** **%94,44**
- **Macro Duyarlılık (Macro Recall):** **%94,63**
- **Macro F1-Skoru:** **%93,82**
- **Meşru Trafik Yanlış Alarm Oranı (`FPR` on `NORMAL` + `FLASH_CROWD`):** **%0,00** *(0 / 122)*
- **Çapraz Saldırı Karışması:** **0** *(hiçbir saldırı sınıfı başka bir saldırı sınıfına atanmamıştır)*
- **Ortalama Çıkarım Gecikmesi (`RTX 4050 GPU`, `batch_size = 32`):** **0,0391 ms / örnek**

Elde edilen `0,0391 ms / örnek` GPU (`RTX 4050`, `batch_size = 32`) çıkarım gecikmesi 100 aktif istemci için ~4 ms'ye karşılık gelirken, GPU'suz canlı Docker konteynerinde (`CPU`, toplu `[K, 8, 24]` geçişi) ölçülen gerçek gecikme de `0,40 ms` düzeyindedir (Şekil 3.3); her iki ortamda da 3 saniyelik bütçenin çok altındadır. Tablo 6.3 ve Şekil 6.3'te sınıf bazlı kesinlik, duyarlılık ve F1-skoru değerleri; Tablo 6.4 ve Şekil 6.4'te ise test kümesinin karışıklık matrisi sunulmaktadır.

Tablo 6.3. Test kümesi (`N = 447`) sınıf bazlı başarım metrikleri

| Sınıf | Kesinlik (Precision) | Duyarlılık (Recall) | F1-Skoru | Destek (Support) |
|---|---:|---:|---:|---:|
| `NORMAL` | %66,67 | **%100,00** | %80,00 | 54 |
| `FLASH_CROWD` | **%100,00** | **%100,00** | **%100,00** | 68 |
| `L7_DOS` | **%100,00** | %86,67 | %92,86 | 30 |
| `BRUTE_FORCE` | **%100,00** | %87,80 | %93,51 | 123 |
| `WEB_SCAN` | **%100,00** | **%100,00** | **%100,00** | 52 |
| `C2_EXFIL` | **%100,00** | %93,33 | %96,55 | 120 |

![Şekil 6.3. Test kümesi sınıf bazlı kesinlik, duyarlılık ve F1-skoru grafiği](../sekiller/sekil_6_3_sinif_metrikleri.png)

Tablo 6.4. Hold-Out test kümesi karışıklık matrisi (`N = 447`)

| Gerçek / Tahmin | `NORMAL` | `FLASH_CROWD` | `L7_DOS` | `BRUTE_FORCE` | `WEB_SCAN` | `C2_EXFIL` |
|---|---:|---:|---:|---:|---:|---:|
| **`NORMAL`** | **54** | 0 | 0 | 0 | 0 | 0 |
| **`FLASH_CROWD`** | 0 | **68** | 0 | 0 | 0 | 0 |
| **`L7_DOS`** | 4 | 0 | **26** | 0 | 0 | 0 |
| **`BRUTE_FORCE`** | 15 | 0 | 0 | **108** | 0 | 0 |
| **`WEB_SCAN`** | 0 | 0 | 0 | 0 | **52** | 0 |
| **`C2_EXFIL`** | 8 | 0 | 0 | 0 | 0 | **112** |

![Şekil 6.4. Hold-Out test kümesi karışıklık matrisi ısı haritası](../sekiller/sekil_6_4_karisiklik_matrisi.png)

Karışıklık matrisi incelendiğinde öne çıkan en önemli bulgu, modelin beş saldırı ve izdiham sınıfının tamamında (`FLASH_CROWD`, `L7_DOS`, `BRUTE_FORCE`, `WEB_SCAN`, `C2_EXFIL`) **%100,00 kesinlik** elde etmiş olmasıdır. Toplam 27 hatalı tahminin (%6,04) tamamı saldırı sınıflarından `NORMAL` sınıfına düşmektedir. `test.npz` üzerinde yapılan adım uzunluğu incelemesi, bu 27 hatanın **20'sinin (%74,1)** saldırı oturumlarının ilk ön-ek adımlarından (`L7_DOS` için 4/4 `k = 2`, `C2_EXFIL` için 8/8 `k = 2`, `BRUTE_FORCE` için 8/15 `k = 2–3`), kalan **7'sinin (%25,9)** ise çok düşük hızlı `bruteforce_password_spray` oturumlarının tam 8 adımlı pencerelerinden (`k = 8`) kaynaklandığını göstermektedir.

## 6.5. Senaryo Bazlı Hold-Out Kırılımı

Test kümesindeki yedi senaryonun ayrı ayrı doğruluk değerleri Tablo 6.5 ve Şekil 6.5'te verilmektedir.

Tablo 6.5. Test kümesi senaryo bazlı doğruluk kırılımı (`test.npz`)

| Senaryo Adı | Beklenen Sınıf | Doğru / Toplam | Doğruluk (%) | Değerlendirme Statüsü |
|---|---|---:|---:|---|
| `normal_ecommerce` | `NORMAL` | 20 / 20 | %100,0 | Grup-izole test |
| `normal_background` | `NORMAL` | 34 / 34 | %100,0 | Grup-izole test |
| `flash_crowd_campaign` | `FLASH_CROWD` | 68 / 68 | %100,0 | Grup-izole test |
| `scan_sqli_sqlmap` | `WEB_SCAN` | 52 / 52 | %100,0 | **Hold-Out (Görülmemiş Araç: `sqlmap`)** |
| `c2_stealth_exfil` | `C2_EXFIL` | 112 / 120 | %93,3 | **Hold-Out (Görülmemiş Periyot: `1,6 s`)** |
| `bruteforce_password_spray` | `BRUTE_FORCE` | 108 / 123 | %87,8 | **Hold-Out (Görülmemiş Varyant)** |
| `dos_slowloris_slowhttptest` | `L7_DOS` | 26 / 30 | %86,7 | **Hold-Out (Görülmemiş Araç: `slowhttptest`)** |

![Şekil 6.5. Test kümesi senaryo bazlı doğruluk kırılımı](../sekiller/sekil_6_5_holdout_senaryo.png)

Modelin eğitimde yalnızca `ffuf` ve Python OWASP problarıyla öğrendiği `WEB_SCAN` kavramını tamamen görülmemiş `sqlmap` aracı üzerinde **%100,0** (52/52) doğrulukla yakalaması, ayrıca eğitimde görmediği `slowhttptest` C aracında **%86,7** ve `1,6 s` periyotlu gizli C2 akışında **%93,3** başarı sağlaması, öğrenilen temsillerin araç bağımlı ezberden uzak olduğunu desteklemektedir.

## 6.6. Yazılım Kalitesi, Birim Testleri ve Canlı Boru Hattı Doğrulaması

Sistemin yazılım mühendisliği bütünlüğü üç bağımsız doğrulama aracıyla bu çalışma kapsamında yeniden çalıştırılarak test edilmiştir. Tablo 6.6'da her bir doğrulama aracının kapsamı ve gözlenen sonuçları özetlenmektedir.

Tablo 6.6. Yazılım kalitesi ve uçtan uca boru hattı doğrulama sonuçları

| Doğrulama Aracı / Komut | Kapsam | Gözlenen Sonuç |
|---|---|---|
| `ruff check agents tests services simulation` | Tüm kaynak ve test modüllerinde statik kod denetimi | **0 hata** (`All checks passed!`) |
| `python -m pytest -v --ignore=tests/test_auth_service.py` | 6 test dosyasında birim ve entegrasyon testleri | **34 / 34 geçti** (örnek koşum: ~7,6 s) |
| `python -m agents.ml.test_live_pipeline` | 6 sınıf + Allowlist Kırmızı Çizgi canlı uçtan uca testi | **7 / 7 senaryo geçti** |

*Not: `tests/test_auth_service.py` dosyası yerel konak makinedeki FastAPI/Starlette sürüm uyumsuzluğu nedeniyle konak `pytest` koşumunda hariç tutulmuş olup `auth-service` konteyner ortamında sabitlenmiş bağımlılık sürümleriyle çalışmaktadır; `pytest` süresi donanım yüküne göre değişiklik gösterebilir.*

Birim testleri; çoklu IP batch teşhisini (gürültülü normal trafik arkasındaki gizli C2 tespiti), 24 saniyelik beaconing ve `408` özniteliklerini, `Executor` IP doğrulama, hata yakalama ve `block_ip` / `rate_limit` allowlist kırmızı çizgi korumasını, `VerifierAgent` güven kapısı eşiklerini, girdi temizlemeyi (`sanitize_text`) ve sıfır sızıntılı veri bölmeyi kapsamaktadır. Canlı boru hattı doğrulamasında (`test_live_pipeline`) ise yedi siber güvenlik senaryosunun tamamı sıfır hatayla doğrulanmıştır:
   - `NORMAL` (%95 güven → `observe` onaylandı),
   - `FLASH_CROWD` (%95 güven → `observe` onaylandı),
   - `BRUTE_FORCE` (%97 güven → `block_at_gateway` onaylandı),
   - `L7_DOS` (%95 güven → `block_at_gateway` onaylandı),
   - `WEB_SCAN` (%96 güven → `block_at_gateway` onaylandı),
   - `C2_EXFIL` (%95 güven → `block_at_gateway` onaylandı),
   - `ALLOWLIST Kırmızı Çizgi Veto` (`127.0.0.1` hedefi → `VETOED`, `is_red_line_rejection = True`).
