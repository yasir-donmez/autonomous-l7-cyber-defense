# 03. Yapay Zeka Modeli: CyberHybridNet

## 1. Modelin Amacı ve Felsefesi
Bu projede kullanılan yapay zeka modelinin adı **CyberHybridNet**'tir ([`agents/ml/model.py`](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/agents/ml/model.py)). 

Ağ trafiğindeki siber saldırılar hem **uzamsal** (aynı anda birden çok göstergenin birlikte bozulması; örneğin SQLi denemesi ile yüksek hata oranının birleşmesi) hem de **zamansal** (zaman içinde belirli bir ritimle tekrarlanması; örneğin sabit aralıklarla gönderilen virüs sinyalleri veya dalgalı DoS darbeleri) özellikler taşır. CyberHybridNet, bu iki boyutu aynı anda modellemek üzere tasarlanmış çok katmanlı hibrit bir derin öğrenme sinir ağıdır.

---

## 2. CyberHybridNet Katman Mimarisi

Modelin veri akışı sırasıyla 4 ana bloktan oluşur:

```
[ Girdi: 8 Zaman Adımı x 24 Öznitelik Tensörü ]
                       │
                       ▼
┌──────────────────────────────────────────────────────────┐
│ 1. Uzamsal Öznitelik Çıkarıcı (1D-CNN)                  │
│    - İki ardışık Conv1d (24 -> 64 -> 64 kanal)           │
│    - BatchNorm1d + GELU Aktivasyonu + Dropout            │
└──────────────────────┬───────────────────────────────────┘
                       │
                       ▼
┌──────────────────────────────────────────────────────────┐
│ 2. Zamansal Dinamik Modelleyici (Çift Yönlü BiLSTM)     │
│    - hidden_size: 64, 2 Katman, bidirectional: True      │
│    - İleri ve geri yönlü zamansal çıkış boyutu: 128       │
└──────────────────────┬───────────────────────────────────┘
                       │
                       ▼
┌──────────────────────────────────────────────────────────┐
│ 3. Tek Başlı Zamansal Dikkat (Temporal Attention)       │
│    - Linear(128, 64) -> Tanh -> Linear(64, 1) -> Softmax │
│    - 8 zaman adımına önem ağırlıkları atar (attention)   │
└──────────────────────┬───────────────────────────────────┘
                       │
                       ▼
┌──────────────────────────────────────────────────────────┐
│ 4. Sınıflandırma Kafası (Dense MLP Head)                 │
│    - Linear(128, 64) -> LayerNorm -> GELU -> Dropout    │
│    - Linear(64, 6) -> Softmax Olasılık Dağılımı         │
└──────────────────────┬───────────────────────────────────┘
                       │
                       ▼
[ Çıktı: 6 Sınıf Olasılık Değerleri (NORMAL, DOS, vb.) ]
```

### A. Girdi Boyutu
* Model girdisi: `[batch_size, 8 zaman adımı, 24 öznitelik]`
* Her istemci için art arda gelen 8 penceredeki 24'er adet sayısal ölçüm bir araya getirilerek 8 adımlık zamansal bir matris oluşturulur.

### B. 1. Katman: 1D-CNN (1-Boyutlu Evrişimli Sinir Ağı)
* İki ardışık evrişim bloğu içerir (`cnn_block1` ve `cnn_block2`). 24 boyutlu öznitelik kanalı 64 filtreli evrişim katmanından geçirilir (`kernel_size=3, padding=1`).
* **Görevi:** 24 farklı öznitelik arasındaki yerel korelasyonları (örneğin istek hızı artarken durum kodlarının nasıl değiştiğini) öğrenir.

### C. 2. Katman: Çift Yönlü BiLSTM (Bidirectional LSTM)
* 2 katmanlı ve çift yönlü bir LSTM (uzun-kısa süreli bellek) katmanıdır.
* Gizli durum boyutu `hidden_size = 64` olarak yapılandırılmıştır. Çift yönlü (`bidirectional=True`) çalıştığı için ileri ve geri durum vektörleri birleştirilir ve toplam çıkış boyutu **128** (`64 * 2`) olur.
* **Görevi:** Saldırının 8 adımlık sekans içerisindeki zaman çizgisini hem baştan sona hem sondan başa doğru tarayarak zamansal bağımlılıkları öğrenir.

### D. 3. Katman: Tek Başlı Zamansal Dikkat (Temporal Attention)
* Kodda `TemporalAttention` sınıfı ile tanımlanmıştır (`Linear(128, 64) -> Tanh -> Linear(64, 1) -> Softmax`).
* **Görevi:** 8 zaman adımının hepsine eşit ağırlık vermek yerine, saldırının en belirgin olduğu kritik tepe anına daha yüksek önem katsayısı (dikkat ağırlığı / attention weight) atar ve 128 boyutlu ağırlıklı bir bağlam vektörü oluşturur. 
* *(Not: Kod yapısında dikkat mekanizması çok başlı değil, **tek başlı zamansal dikkat projeksiyonu** olarak kurgulanmıştır).*

### E. 4. Katman: Sınıflandırma Kafası (MLP)
* 128 boyutlu bağlam vektörünü alır; `Linear(128, 64)`, katman normalizasyonu (`LayerNorm`), `GELU` aktivasyonu ve `Linear(64, 6)` katmanlarından geçirir.
* Son katmandaki Softmax fonksiyonu ile 6 farklı tehdit sınıfına ait olasılık değerleri üretilir.

---

## 3. Loglardan Çıkarılan 24 Öznitelik

Öznitelik çıkarım motoru ([`agents/ml/features.py`](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/agents/ml/features.py)), her istemci için aşağıdaki 24 sayısal göstergeyi hesaplar:

### A. Hacim ve Hız Göstergeleri (DoS Tespiti)
1. `req_rate`: Saniyedeki istek hızı (req/s).
2. `peak_5s`: 5 saniyelik aralıktaki en yüksek istek patlaması.
3. `global_ip_share`: İstemcinin tüm sunucu trafiğindeki yüzde payı (0.0 - 1.0).
4. `unique_sources_norm`: Ağdaki toplam tekil istemci çeşitliliği (Flash Crowd ayrımında kullanılır).

### B. Zamanlama ve Periyot Göstergeleri (Zararlı Yazılım / C2 Tespiti)
5. `inter_arrival_mean`: İstekler arasındaki ortalama bekleme süresi (saniye).
6. `inter_arrival_std`: Bekleme sürelerinin standart sapması (değişkenliği).
7. `cv`: Varyasyon katsayısı (standart sapmanın ortalamaya oranı). İnsanlarda değişkendir, zararlı yazılım sinyallerinde çok düşüktür.
8. `beacon_score`: Periyodik komuta kontrol (C2) kalp atışı skoru (`1.0 - cv`).

### C. HTTP Metot ve Durum Kodu Oranları (Saldırı Türü Ayrımı)
9. `post_ratio`: POST metodu kullanım oranı (ağır sipariş yükü veya form doldurma).
10. `status_2xx_ratio`: Başarılı HTTP 2xx yanıt oranı (meşru kullanıcı göstergesi).
11. `status_401_ratio`: HTTP 401 yetki hatası oranı (kaba kuvvet şifre denemesi göstergesi).
12. `status_403_ratio`: HTTP 403 erişim reddi oranı.
13. `status_404_ratio`: HTTP 404 bulunamadı oranı (dizin ve dosya taraması göstergesi).
14. `status_5xx_ratio`: HTTP 5xx sunucu arıza oranı (servis çökertme göstergesi).

### D. Adli Yük ve Güvenlik İmzaları (Zafiyet ve Sızıntı Tespiti)
15. `unique_paths_ratio`: Erişilen tekil URL yollarının toplam isteğe oranı.
16. `unique_404_ratio`: Bulunamayan tekil hata yollarının oranı.
17. `avg_bytes_sent`: İstek başına sunucudan dönen ortalama bayt miktarı (veri sızdırma göstergesi).
18. `sens_hits_norm`: `/orders/export` gibi hassas uç noktalara yapılan istek sayısı.
19. `avg_latency`: İsteklerin sunucuda işlenme süresi (saniye).
20. `uri_entropy_avg`: URL karakter dizisinin Shannon Bilgi Entropisi (rastgele üretilmiş token'lar ve şifreli veri tespiti).
21. `sqli_score_max`: URL içinde tespit edilen SQL Injection imza yoğunluğu (0.0 - 1.0).
22. `xss_score_max`: URL içinde tespit edilen Cross-Site Scripting (XSS) imza yoğunluğu (0.0 - 1.0).
23. `traversal_score_max`: Dizin atlatma (`../etc/passwd`) imza yoğunluğu (0.0 - 1.0).
24. `special_char_ratio_avg`: URL içerisindeki özel sembollerin (`<`, `>`, `'`, `;`) oranı.

---

## 4. Teşhis Edilen 6 Tehdit Sınıfı

1. **`NORMAL`:** Sistem taban çizgisindeki olağan kullanıcı trafiği.
2. **`FLASH_CROWD`:** İndirim veya kampanya dönemlerindeki meşru müşteri izdihamı (çok sayıda farklı IP, sıfıra yakın hata oranı).
3. **`DOS`:** Tek bir kaynaktan sunucu kapasitesini tüketmeye yönelik yüksek hacimli istek seli.
4. **`BRUTEFORCE`:** `/auth/login` uç noktasına yönelik peş peşe yetkisiz giriş ve şifre tahmin denemeleri.
5. **`SCANNING`:** Sistemde var olmayan gizli dosya, konfigürasyon ve yönetim yollarını arayan OWASP keşif taramaları.
6. **`MALWARE`:** Sabit zaman aralıklı komuta kontrol (C2) kalp atışı veya hassas uç noktalardan anormal büyüklükte veri sızdırma davranışı.

---

## 5. Model, Veri ve Eğitim Süreci Özeti

### A. Temel Dosyalar ve İşlevleri:
* **[`simulation/v2/pipeline/dataset_builder.py`](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/simulation/v2/pipeline/dataset_builder.py):** Gerçek Nginx loglarından `agents.ml.features` kodunu kullanarak 24 öznitelikli sekans tensörleri (`train.npz`, `val.npz`, `test.npz`) üreten veri kümesi derleyicisidir.
* **[`agents/ml/train.py`](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/agents/ml/train.py):** Modeli gerçek `train.npz`, `val.npz` ve `test.npz` (görülmemiş araçlar) ile eğiten, sıfır veri sızıntısıyla `norm_stats.npz` çıkaran ve en iyi ağırlıkları `agents/ml/weights/cyber_hybrid_net.pt` dosyasına kaydeden eğitim betiğidir.
* **[`agents/ml/inference.py`](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/agents/ml/inference.py):** Eğitilmiş model ağırlıklarını ve normalizasyon istatistiklerini (`norm_stats.npz`) yükleyerek tekil bir istemci IP'si için anlık sınıf tahmini yapan motor (`DLInferenceEngine`).
* **[`agents/ml/test_live_pipeline.py`](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/agents/ml/test_live_pipeline.py):** 7 farklı siber güvenlik senaryosunu (Normal, İzdiham, Brute-force, DoS, Tarama, Malware, Kırmızı Çizgi Allowlist) uçtan uca simüle ederek model ve denetçiyi doğrulayan test betiğidir.

### B. Model Eğitim Hiperparametreleri ve Optimizasyon Özeti (`agents/ml/train.py`):
1. **Sıfır Sızıntılı Z-Score Normalizasyonu:** $\mu_{train}$ ve $\sigma_{train}$ istatistikleri SADECE `train.npz` üzerinden hesaplanır (`norm_stats.npz`). Sabit özelliklerde sıfıra bölmeyi önlemek için $\sigma < 10^{-3}$ olan standart sapmalar $1.0$ kabul edilir.
2. **Kayıp Fonksiyonu (Weighted CrossEntropyLoss):** Sınıf dengesizliğini gidermek için ters frekans formülü $w_c = \min(N / (K \cdot N_c), 8.0)$ uygulanmıştır. Meşru kullanıcıları (NORMAL ve FLASH_CROWD) yanlış alarmlara karşı korumak için bu iki sınıfa **%20 ilave ceza ağırlığı ($\times 1.2$)** tanımlanmıştır.
3. **Optimizasyon (AdamW):** Öğrenme oranı $lr = 10^{-3}$, aşırı ezberlemeyi önleyen ağırlık sönümleme $weight\_decay = 10^{-4}$ (L2 regülerleştirme).
4. **Öğrenme Oranı Zamanlayıcısı (CosineAnnealingLR):** 30 epoch boyunca $10^{-3}$ seviyesinden $10^{-5}$ tabanına kosinüs eğrisiyle sönümlenir.
5. **Gradyan Kırpma (Gradient Clipping):** BiLSTM katmanlarında patlayan gradyanları önlemek için azami norm $1.5$ ile sınırlandırılmıştır (`clip_grad_norm_ = 1.5`).
6. **En İyi Model Kaydetme Kriteri:** Checkpoint seçiminde $\text{Score} = (Val\_Macro\_F1 \times 10.0) - Val\_Loss$ bileşik metriği kullanılır (`batch_size = 32`, `30 epoch`).

*(Detaylı araç dökümü, sekans sayıları ve eğitim matematiği için bkz: [`doc/06_EGITIM_VE_ARACLAR_RAPORU.md`](06_EGITIM_VE_ARACLAR_RAPORU.md)).*
