# 5. CYBERHYBRIDNET MODELİ VE OTONOM SAVUNMA AJANLARI

Bu bölümde, Katman 7 HTTP telemetrisini sınıflandırmak üzere tasarlanan **CyberHybridNet** derin öğrenme mimarisi, veri sızıntısız eğitim süreci ve model çıktısını güvenli ağ geçidi kurallarına dönüştüren dört katmanlı otonom savunma ajanı boru hattı ayrıntılı olarak açıklanmaktadır.

## 5.1. CyberHybridNet Derin Öğrenme Mimarisi

Katman 7 saldırıları hem tek bir pencere içindeki öznitelikler arası yerel ilişkilerde (örneğin `404` oranıyla birlikte SQLi/XSS imza skorlarının yükselmesi) hem de 24 saniyelik oturum boyunca ortaya çıkan zamansal örüntülerde (örneğin periyodik C2 yoklamaları veya artan Slowloris zaman aşımları) belirginleşmektedir. Bu iki boyutlu yapıyı aynı anda modellemek amacıyla `agents/ml/model.py` içinde tanımlanan `CyberHybridNet` mimarisi dört ardışık aşamadan oluşturulmuştur [21], [26]. Şekil 5.1'de modelin blok diyagramı gösterilmektedir.

![Şekil 5.1. CyberHybridNet derin öğrenme modeli blok diyagramı](../sekiller/sekil_5_1_cyberhybridnet_mimari.png)

### 5.1.1. Mekânsal Öznitelik Çıkarıcı (1D-CNN Blokları)

Modele `[B, 8, 24]` boyutunda giren sekans tensörü, zaman ekseni boyunca tek boyutlu evrişim uygulanabilmesi için `[B, 24, 8]` biçimine dönüştürülür (`transpose(1, 2)`). Ardından her biri `Conv1d(kernel_size=3, padding=1)`, `BatchNorm1d`, `GELU` aktivasyonu ve `Dropout(0,25)` katmanlarından oluşan iki ardışık evrişim bloğu çalıştırılır [17], [27], [28], [29]. Birinci blok 24 giriş kanalını 64 kanala genişletirken, ikinci blok 64 kanalı koruyarak komşu 3 saniyelik adımlar arasındaki yerel öznitelik kombinasyonlarını öğrenir. `BatchNorm1d` iç kovaryans kaymasını azaltarak eğitimi kararlı hâle getirirken [27], `GELU` aktivasyon fonksiyonu `x·Φ(x)` formülüyle pürüzsüz ve olasılıksal bir doğrusal olmama sunar [28].

### 5.1.2. Çift Yönlü Zamansal Modelleyici (2-Katmanlı BiLSTM)

Evrişim bloklarından çıkan `[B, 64, 8]` tensörü tekrar `[B, 8, 64]` biçimine çevrilerek iki katmanlı çift yönlü Uzun Kısa Süreli Bellek (BiLSTM) ağına aktarılır [18], [19]. Her bir LSTM katmanında gizli durum boyutu `hidden_size = 64` ve katmanlar arası `dropout = 0,25` olarak ayarlanmıştır. Çift yönlü yapı sayesinde her zaman adımı yalnızca geçmiş adımların değil aynı zamanda pencere içindeki sonraki adımların bağlamını da taşır [19]; böylece sekiz zaman adımının her biri için `64 × 2 = 128` boyutlu gizli temsil vektörü (`hₜ ∈ ℝ¹²⁸`) üretilir.

### 5.1.3. Tek Başlı Toplamsal Zamansal Dikkat (Additive Temporal Attention)

Bir saldırı oturumunun 24 saniyelik penceresindeki her üç saniyelik adım aynı bilgi yoğunluğuna sahip değildir; örneğin C2 veri sızdırma akışında `/orders/export` isteğinin gerçekleştiği adım veya Slowloris saldırısında zaman aşımı yanıtlarının biriktiği adım karar açısından çok daha belirleyicidir. Bu adımlara dinamik önem ağırlığı atamak üzere `TemporalAttention` modülü tek başlı toplamsal zamansal dikkat mekanizmasını uygular [20]:

$$eₜ = vᵀ · tanh(W · hₜ + b₁) + b₂$$

$$αₜ = exp(eₜ) / Σⱼ₌₁⁸ exp(eⱼ)$$

$$c = Σₜ₌₁⁸ αₜ · hₜ$$

Burada `W ∈ ℝ⁶⁴ˣ¹²⁸` ve `v ∈ ℝ⁶⁴` öğrenilebilir projeksiyon ağırlıklarıdır. Elde edilen `α = [α₁, ..., α₈]` dikkat ağırlıkları toplamı `1,0` olan bir olasılık dağılımı oluşturur ve hem bağlam vektörü `c ∈ ℝ¹²⁸` hesabında kullanılır hem de kontrol paneline Açıklanabilir Yapay Zekâ (XAI) çıktısı olarak sunulur.

### 5.1.4. Yoğun Sınıflandırma Kafası ve Parametre Dökümü

Bağlam vektörü `c`, `Linear(128 → 64)`, `LayerNorm(64)` [30], `GELU`, `Dropout(0,25)` ve son olarak `Linear(64 → 6)` katmanlarından geçirilerek altı kanonik sınıfa ait logit değerleri üretilir. PyTorch ortamında doğrulandığı üzere model toplam **200.263** eğitilebilir parametre içermektedir. Tablo 5.1'de katmanların giriş-çıkış tensör boyutları ve parametre sayıları verilmektedir.

Tablo 5.1. CyberHybridNet katman yapısı, tensör boyutları ve parametre dökümü

| Katman / Blok | Alt Bileşenler | Çıkış Boyutu | Parametre Sayısı |
|---|---|---|---:|
| Girdi ve Dönüşüm | `transpose(1, 2)` | `[B, 24, 8]` | 0 |
| `cnn_block1` | `Conv1d(24→64, k=3, p=1) + BN + GELU + Drop(0,25)` | `[B, 64, 8]` | 4.800 |
| `cnn_block2` | `Conv1d(64→64, k=3, p=1) + BN + GELU + Drop(0,25)` | `[B, 64, 8]` | 12.480 |
| `lstm` (2 Katman BiLSTM) | `hidden=64`, `bidirectional=True`, `dropout=0,25` | `[B, 8, 128]` | 165.888 |
| `attention` | `Linear(128→64) + Tanh + Linear(64→1) + Softmax` | `[B, 128]` ve `[B, 8]` | 8.321 |
| `classifier` | `Linear(128→64) + LayerNorm + GELU + Drop + Linear(64→6)` | `[B, 6]` | 8.774 |
| **Toplam** | **Tüm Eğitilebilir Parametreler** | **6 Sınıf + 8 Dikkat** | **200.263** |

## 5.2. Eğitim Boru Hattı ve Sızıntısız Optimizasyon

Model eğitimi `agents/ml/train.py` modülü üzerinden PyTorch [26] ile deterministik `seed = 42` tohumu kullanılarak yürütülmektedir. Eğitim başlangıcında `train.npz` içindeki `class_names` dizisinin `CLASS_NAMES` ile birebir uyumlu olduğu doğrulanarak olası etiket indeksi kaymaları engellenir.

Sıfır veri sızıntısı ilkesi gereği [5], her bir öznitelik boyutu için Z-score normalizasyon parametreleri (`mean` ve `std`) **yalnızca `train.npz`** üzerinde hesaplanıp `agents/ml/weights/norm_stats.npz` dosyasına kaydedilir (`std < 1e-3` olan sabit sütunlar `1,0` olarak korunur). Doğrulama, test ve canlı çıkarım aşamalarında bu eğitim parametreleri uygulanır ve uç değerlerin gradyanları bozmasını önlemek için `[-10,0, 10,0]` aralığında simetrik kırpma yapılır:

$$x̃ₜ,d = clip((xₜ,d − μd_train) / σd_train, −10,0, 10,0)$$

Eğitim sırasında sınıf dengesizliğini telafi etmek amacıyla her sınıf için ağırlık katsayısı hesaplanır; ayrıca meşru trafikte yanlış alarm maliyetinin kritikliği nedeniyle [8] `NORMAL` ve `FLASH_CROWD` sınıflarının ağırlıkları `1,2` çarpanıyla artırılır. Aşırı özgüvenli yanlış tahminlerin önüne geçmek ve `VerifierAgent` güven kapısının anlamlı olasılık ayrımı yapabilmesini sağlamak için `CrossEntropyLoss` içinde `label_smoothing = 0,05` kullanılmıştır [31]:

$$w_c = min(N_train / (6 · N_c), 8,0) · α_c   (meşru sınıflar için α_c = 1,2; saldırı sınıfları için α_c = 1,0)$$

Optimizasyon, azami `35` epoch olarak yapılandırılan eğitimde `AdamW` (`lr = 1e-3`, `weight_decay = 1e-4`) [32] ve öğrenme oranını `1e-5` tabanına indiren `CosineAnnealingLR` zamanlayıcısı [33] ile `32` yığın boyutunda (`batch_size = 32`) gerçekleştirilir. Her adımda `max_norm = 1,5` gradyan kırpması uygulanır. En iyi ağırlık kontrol noktası doğrulama bileşik ölçütüne göre seçilir; en az 12 epoch tamamlandıktan sonra doğrulama skorunun `patience = 8` epoch boyunca iyileşmemesi hâlinde erken durdurma (*early stopping*) devreye girer:

$$S_val = (val_MacroF1 × 10,0) − val_loss$$

## 5.3. Canlı Çıkarsama Motoru (`DLInferenceEngine`)

`agents/ml/inference.py` içindeki `DLInferenceEngine`, eğitilmiş `cyber_hybrid_net.pt` ağırlıklarını ve normalizasyon istatistiklerini yükler. `predict_batch()` metodu aktif tüm istemcilere ait `[K, 8, 24]` tensörlerini Z-score ile normalize edip `[-10,0, 10,0]` aralığına kırptıktan sonra tek bir `torch.no_grad()` ileri geçişinde değerlendirir. Her istemci için tahmin edilen sınıf, `class_probabilities` olasılık dağılımı, 8 adımlı `attention_weights` dikkat vektörü, `attention_peak_step` tepe zaman adımı, örnek başına çıkarım süresi ve son adım özniteliklerinden türetilen `forensic_evidence` adli kanıt özeti (`IndictmentReport`) üretilir. Sınıf → aday eylem eşlemesi sadeleştirilmiş L7 çevre savunma modeline göre yürütülmektedir: `NORMAL` ve `FLASH_CROWD` için `observe`; tüm saldırı sınıfları (`L7_DOS`, `BRUTE_FORCE`, `WEB_SCAN`, `C2_EXFIL`) için başlangıç aday eylemi `block_at_gateway` olarak belirlenir.

## 5.4. Dört Katmanlı Otonom Savunma Ajanları ve Guardrail Kalkanı

`defense-agent` servisi her üç saniyede bir Şekil 5.2'de MAPE-K soyutlamasıyla özetlenen ve Şekil 5.3'te ayrıntılı akış diyagramı sunulan dört katmanlı kapalı otonom savunma döngüsünü işletir [4].

![Şekil 5.2. MAPE-K referans modeli ve 4 katmanlı otonom savunma döngüsü](../sekiller/sekil_5_2_ajan_mapek_akis.png)

![Şekil 5.3. Yapay zekâ teşhisi ve otonom müdahale akışı](../sekiller/sekil_5_3_yapay_zeka_mudahale_akisi.png)

### 5.4.1. Gözlemci Ajan ve Kayan Bellek (`ObserverAgent` ve `BehaviorTracker`)

`ObserverAgent` (`agents/observer.py`), Nginx `access.json.log` dosyasını dosya imleci (`last_pos`) takibiyle yalnızca yeni eklenen satırları okuyacak şekilde tarar. Başlangıçta imleç dosya sonuna konumlandırılır; böylece ajan devreye girdiğinde geçmişten kalan eski logları yeniden işleyerek yanlış alarm üretmez. Her yeni log satırında `x_forwarded_for` öncelikli olmak üzere gerçek istemci IP'si, HTTP durum kodu, temel yol, yanıt boyutu (`bytes_sent`), istek işleme süresi (`request_time`) ve varsa `request_body` içeriği ayıklanır ve olaylar `BehaviorTracker` (`agents/behavior.py`) içine eklenir.

`BehaviorTracker`, her IP için son `SEQUENCE_WINDOW_SECONDS = 24` saniyelik olay geçmişini (`deque`) tutar; her pencere adımında süresi dolan kayıtları `evict(max_event_ts)` ile temizler ve aktif her IP için `commit_window_step()` üzerinden `extract_step_features()` çağrısıyla son 8 adımın `[8, 24]` vektörlerini günceller. Eğitim boru hattındaki `DatasetBuilder` ile birebir aynı öznitelik çıkarıcının ve aynı 24 saniyelik `rolling_timestamps` mantığının kullanılması, canlı sistemde özellik dağılımı kayması (*train-serve skew*) riskini en aza indirir. Ayrıca `snapshot()` metoduyla her aktif IP için 24 saniyelik özet istatistikler (`n_401`, `n_404`, `n_408`, `peak_5s`, `sens_hits`, `beacon`) hesaplanarak `WindowStats` üzerinden kontrol paneline aktarılır.

### 5.4.2. Toplu Teşhis Ajanı (`DiagnosticianAgent`)

Eski tekil yaklaşımlarda yalnızca en yüksek istek sayısına sahip `top_ips[0]` adresinin incelenmesi, arka planda yüksek hacimli normal bir kullanıcı varken düşük hızla ilerleyen `C2_EXFIL` veya `password_spray` saldırılarının tamamen kaçırılmasına yol açmaktaydı. `DiagnosticianAgent` (`agents/diagnostician.py`) bu kör noktayı ortadan kaldırır: `BehaviorTracker.get_active_step_vectors(exclude_protected=True)` ile beyaz liste dışındaki **tüm aktif istemcilerin** sekanslarını toplar ve `default_engine.evaluate_batch()` üzerinden tek bir GPU/CPU ileri geçişinde sınıflandırır. Kayan tamponda henüz vektör oluşmamış istisnai test veya geri dönüş durumları için `raw_requests_buffer` ve `WindowStats` özetine dayanan iki aşamalı bir yedek toplama yolu da korunmuştur.

Birden fazla tehdit tespit edilmesi durumunda raporlar kritik sıraya göre (`C2_EXFIL` > `L7_DOS` > `BRUTE_FORCE` > `WEB_SCAN`) ve yüksek güven önceliğiyle sıralanarak tamamı planlama aşamasına iletilir. Bu sayede sekiz IP ile eşzamanlı saldıran bir DDoS akışında veya aynı anda farklı IP'lerden gelen hibrit bir saldırıda hiçbir tehdit kaynağı gözden kaçmaz. Hiç tehdit yoksa penceredeki en yüksek güvenli `FLASH_CROWD` veya `NORMAL` raporu döndürülür.

### 5.4.3. Güvenlik Denetçisi ve Müdahale Planlayıcısı (`VerifierAgent` ve `ResponderAgent`)

Sınırlandırılmış özerklik ilkesi `VerifierAgent` (`agents/verifier.py`) ve `security.py` tarafından deterministik olarak uygulanır. Ayrıca harici başlıklardan gelen metinlerin log enjeksiyonuna yol açmaması için `sanitize_text()`, `sanitize_user_agent()` ve `sanitize_endpoint()` yardımcıları kontrol karakterlerini ve tehlikeli ayraçları temizler. Teşhis edilen her tehdit iki zorunlu kademeden geçirilir:

1. **Kırmızı Çizgi Altyapı Koruması (`check_allowlist`):** `ALLOWLIST` kümesinde yer alan `127.0.0.1`, `::1`, `localhost`, `gateway`, `nginx-gateway`, `auth-service`, `order-service`, `payment-service`, `defense-agent`, `host.docker.internal`, `cyber-simulation` ve `simulation` adlarının yanı sıra Docker API üzerinden bu servislere atanmış iç konteyner IP'leri kontrol edilir. Korumalı bir hedefe yönelik her türlü engelleme veya hız sınırlama önerisi koşulsuz olarak **`VETOED`** edilir, `is_red_line_rejection=True` olarak işaretlenir ve olay kırmızı çizgi denetim günlüğüne işlenir.
2. **İki Aşamalı Nöral Güven Kapısı:** Altyapı denetimini geçen hedefler model güven skoruna (`confidence`) göre sınıflandırılır:
   - `güven ≥ 0,82`: **`APPROVED`** — Aday eylem (`block_at_gateway`) `TTL = 30 sn` süresiyle tam olarak onaylanır.
   - `0,65 ≤ güven < 0,82`: **`DOWNGRADED`** — Tam engelleme riskini önlemek amacıyla eylem ihtiyati hız sınırlamasına (`rate_limit`, `TTL = 30 sn`) düşürülür.
   - `güven < 0,65`: **`DOWNGRADED`** — Yetersiz kanıt nedeniyle müdahale edilmez, istemci yalnızca gözlem (`observe`) modunda izlenir.

Tablo 5.2'de `VerifierAgent` karar matrisi tüm olası girdiler için özetlenmektedir.

Tablo 5.2. `VerifierAgent` kırmızı çizgi ve nöral güven kapısı karar matrisi

| Hedef Durumu / Allowlist | Model Teşhisi | Güven Skoru (`p`) | Denetim Hükmü | Onaylanan Eylem | TTL |
|---|---|---|---|---|---:|
| Korumalı Altyapı (`ALLOWLIST`) | Herhangi bir tehdit | Herhangi bir değer | `VETOED` (Kırmızı Çizgi) | `observe` | 0 sn |
| Dış İstemci | `NORMAL` / `FLASH_CROWD` | Herhangi bir değer | `APPROVED` | `observe` | 0 sn |
| Dış İstemci | Saldırı sınıfı | `p < 0,65` | `DOWNGRADED` | `observe` | 0 sn |
| Dış İstemci | Saldırı sınıfı | `0,65 ≤ p < 0,82` | `DOWNGRADED` | `rate_limit` | 30 sn |
| Dış İstemci | `L7_DOS` / `BRUTE_FORCE` / `WEB_SCAN` / `C2_EXFIL` | `p ≥ 0,82` | `APPROVED` | `block_at_gateway` | 30 sn |

`ResponderAgent` (`agents/responder.py`), penceredeki tüm tehdit raporları için bağımsız `VerifierAgent.audit()` çalıştırarak onaylı `ActionProposal` listesini oluşturur ve konteyner düzeyinde zorlayıcı müdahaleler yerine yalnızca güvenli L7 ağ geçidi eylemlerini (`block_at_gateway`, `rate_limit`, `observe`) planlar. Arka uç mikroservislerin sağlık durumları (`auth-service`, `order-service`, `payment-service`) ise `Executor.check_health()` tarafından periyodik olarak sorgulanıp `system_state.service_health` kaydına işlenerek topoloji paneline aktarılır.

### 5.4.4. Eylem İcra Motoru ve Bilgi Tabanı (`Executor` ve `SystemState`)

`Executor` (`agents/executor.py`), yalnızca `approved_by_guardrails=True` işaretli teklifleri icra eder ve savunma hattı içinde de ikinci bir IPv4/IPv6 doğrulama (`ipaddress.ip_address`) ve kırmızı çizgi kontrolü uygular:
- **`block_at_gateway`:** Geçerli IP adresini `blocklist.conf` dosyasına `deny <IP>;` olarak ekler, `nginx -s reload` çalıştırır ve `TTL = 30 sn` karantina kaydını başlatır; bu IP'den gelen sonraki tüm istekler HTTP `403 Forbidden` ile durdurulur. Zaten karantinadaki bir IP için kuralı tekrar yazmadan yalnızca TTL süresini yeniler. Olası bir engelleme taşkınını önlemek için son 60 saniyede azami 30 yeni engelleme sınırı (`recent_block_timestamps`) uygulanır; sınır aşıldığında yeni engeller kırmızı çizgi korumasıyla reddedilir.
- **`rate_limit`:** Hedef IP'yi `ratelimit.conf` dosyasına `<IP> 1;` olarak yazar ve Nginx'in `2 req/s` (`burst=3`, `limit_req_status 429`) hız sınırlamasını etkinleştirir; eşiği aşan istemciler HTTP `429 Too Many Requests` yanıtı alır ve karar `active_rate_limits` üzerinde `TTL = 30 sn` ile izlenir.
- **`release`:** `process_quarantines()` çağrısıyla `TTL = 30 sn` süresi dolan engelleme (`blocklist.conf`) ve hız sınırı (`ratelimit.conf`) kurallarını otomatik olarak kaldırır ve Nginx yapılandırmasını canlı yeniler.

Son olarak `SystemState` (`agents/state.py`), tüm katmanların paylaştığı bilgi tabanı görevini görür. Son 100 pencereyi (`window_history`), son 1.000 ham isteği (`raw_requests_buffer`), son 30 döngü kaydını (`cycles`), son 100 günlük girdisini (`scratchpad`), aktif karantinaları (`active_quarantines`), aktif hız sınırlamalarını (`active_rate_limits`) ve `service_health` durumunu bellekte tutar. Ayrıca `get_traffic_summary()` özetleyicisi, hassas veri dökümü veya kimlik doğrulama uç noktalarının (`/orders/export`, `/auth`) tetiklendiği pencerelerde duyarlı veri sızdırma eşik değerini `20.000 B` düzeyinden `8.000 B` seviyesine çekerek büyük boyutlu yanıtların (`exfiltration_ips`) gözden kaçmasını önler.
