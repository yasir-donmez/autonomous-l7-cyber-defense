# Derin Öğrenme Tabanlı Otonom Savunma ve Ajan Kurgusu (Adım 2 Tasarımı)

> **Belge Amacı:** Sistemin eski Qwen LLM (ReAct) döneminden kalma artıklarını, çalışma zamanı hatalarını ve tek IP kör noktalarını tamamen temizleyerek; 1. Adımda oluşturulan L7 veri kaynağıyla uçtan uca uyumlu, sıfırdan kurgulanmış **CyberHybridNet tabanlı 4 katmanlı otonom savunma mimarisini** kodlamaya geçmeden önce tanımlamak.
> **Kapsam Dışı:** `dashboard/` arayüzüne bu adımda dokunulmayacaktır.

---

## 1. Mevcut `agents/` Kodunda Tespit Edilen Hatalar ve Eski LLM Kalıntıları

Yapılan statik ve akış analizinde, eski Qwen LLM döneminden doğrudan devralınan veya yama üzerine yama eklenirken oluşan şu somut sorunlar tespit edilmiştir:

| # | Dosya | Tespit Edilen Sorun / Bug | Gerçek Etkisi |
|---|---|---|---|
| 1 | [diagnostician.py](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/agents/diagnostician.py#L99-L154) | **Tek IP Kör Noktası:** Yalnızca `top_ips[0]` (en çok istek atan tek IP) modele veriliyor | Eski LLM yavaş olduğu için tek IP seçiliyordu; arka plan trafiği varken düşük hızlı `C2_EXFIL`, `password_spray` veya çoklu kaynaklı `L7_DOS` (DDoS) tamamen kaçırılıyor |
| 2 | [features.py](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/agents/ml/features.py#L202-L206) | **3s Pencere Beaconing Hatası:** `beacon_score` için `len(intervals) >= 4` şartı yalnızca 3 saniyelik pencerede aranıyor | `0.8s` veya `1.6s` periyotlu C2 akışı 3 saniyede en fazla 2–3 aralık üretir; `beacon_score` canlı testte `0.00` çıkıyordu |
| 3 | [features.py](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/agents/ml/features.py#L231-L242) | **Slowloris `408` Körlüğü:** HTTP `408 Request Timeout` hiçbir öznitelikte izlenmiyor | `slowhttptest` ile oluşan `408` yanıtları diğer `4xx`/`5xx` sütunlarında kayboluyor |
| 4 | [behavior.py](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/agents/behavior.py#L198-L335) | **Ölü LLM Kalıntıları ve Çift Kafa:** `format_telemetry_table()` (LLM prompt tablosu) ve `classify()` (eski kural motoru) karar hattında kullanılmıyor | Her 3 saniyede bir boşuna CPU harcıyor; eski sınıf isimlerini (`DOS`, `BRUTEFORCE`, `SCANNING`, `MALWARE`) yaşatıyor |
| 5 | [executor.py](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/agents/executor.py#L203-L205) | **Çalışma Zamanı Hatası:** Zaten karantinadaki IP için var olmayan `system_state.quarantine_ip(...)` çağrısı + eski `attacker-container` kontrolü | `AttributeError` fırlatarak yakalanıp `False` dönmesine yol açıyor (doğrusu `add_quarantine`) |
| 6 | [diagnostician.py](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/agents/diagnostician.py#L119-L122) | **Çalışma Zamanı Hatası:** Var olmayan `system_state.raw_requests` alanı okunuyor | `system_state` içindeki gerçek alan `raw_requests_buffer`; fallback yolu hiç çalışmıyor |
| 7 | [state.py](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/agents/state.py#L45-L83) | `Optional` import eksik + `is_alarm_active` hiçbir yerde `True` yapılmıyor | Saldırı anında baseline poisoning koruması devreye girmiyor; `get_memory_summary()` (LLM artığı) ölü duruyor |
| 8 | [model.py](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/agents/ml/model.py#L13-L58) | **Akademik İsimlendirme Hatası:** Docstring'de *"Temporal Multi-Head Self-Attention"* yazıyor | Kod aslında **Single-Head Additive Temporal Attention** (`Linear -> Tanh -> Linear -> Softmax`). Jüri kod incelemesinde tutarsızlık yaratır |
| 9 | [main.py](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/agents/main.py#L349-L363) | `scenario_map` silinmiş eski YAML dosyalarına (`dos_pulsating.yaml`, `bruteforce_sqli.yaml` vb.) bakıyor | API üzerinden senaryo tetikleme hata veriyor |
| 10 | [verifier.py](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/agents/verifier.py#L42), [models.py](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/agents/models.py#L51-L99) | `LLM_ERROR`, `STEP_LIMIT`, `MISSING_DECISION_FIELD`, `critic_verdict` gibi LLM dönemi alanları | Kodun okunabilirliğini ve mimari bütünlüğünü bozuyor |

---

## 2. Sıfırdan Temiz 4 Katmanlı Otonom Savunma Mimarisi

Yeni mimari, bir LLM sohbet döngüsü değil; **yüksek hızlı gözlem → toplu (batch) derin öğrenme çıkarımı → deterministik guardrail denetimi → Ağ Geçidi / Docker icrası** üzerine kurulu gerçek zamanlı bir kapalı döngüdür (`WINDOW_SIZE_SECONDS = 3s`).

```
Ağ Geçidi (access.json.log)
   │
   ▼  (Her 3 saniyede)
[1. GÖZLEM & ÖZNİTELİK MOTORU]  (observer.py + behavior.py + ml/features.py)
   │  • Aktif tüm IP'lerin 3s pencere + 30s kayan zaman damgası belleği
   │  • Her aktif IP için [8 x 24] tensör (eğitimle birebir aynı kod!)
   ▼
[2. TOPLU DL TEŞHİS MOTORU]    (ml/model.py + ml/inference.py + diagnostician.py)
   │  • CyberHybridNet (1D-CNN + 2L BiLSTM + Single-Head Additive Attention)
   │  • Tüm aktif IP'leri tek batch forward geçişinde (< 2 ms) sınıflandırır
   │  • Birden fazla saldırgan varsa HEPSİNİ listeler (önce en kritik tehdit)
   ▼
[3. GUARDRAIL & PLANLAYICI]     (security.py + verifier.py + responder.py)
   │  • Kırmızı Çizgi Allowlist (asla engellenmez -> VETOED)
   │  • Güven Kapısı: >=0.82 APPROVED | 0.65-0.82 rate_limit | <0.65 observe
   │  • Flash Crowd koruması + Mikroservis Self-Healing (restart_service)
   ▼
[4. İCRA MOTORU & DURUM]        (executor.py + state.py + main.py)
      • Ağ Geçidi blocklist.conf / ratelimit.conf + Docker network isolate
      • TTL karantina takibi + baseline poisoning koruması (is_alarm_active)
```

---

## 3. Katman Bazlı Tasarım Detayları

### 3.1. Katman 1 — Gözlemci, Kayan Bellek ve 24 Öznitelik Motoru
* **Eski LLM Tablosu ve Eski Kural Sınıflandırıcısı Kaldırılır:**
  - `behavior.py` sadeleştirilip gerçek görevine (`BehaviorTracker` — istemci kayan pencere tamponu ve sekans yöneticisi) odaklanır; `format_telemetry_table()` ve ölü `classify()` tamamen kaldırılır.
  - Eski LLM döneminden kalan ayrı `BEHAVIOR_WINDOW_SECONDS = 30s` penceresi kaldırılır; tüm sistemde tekil zaman ufku **`SEQUENCE_WINDOW_SECONDS = SEQ_LEN × WINDOW_SIZE_SECONDS = 24s` (`8 × 3s`)** olarak birleştirilir.
* **Kayan Zaman Penceresiyle Beaconing (Sıfır Train-Serve Skew):**
  - `extract_step_features(reqs, duration=3.0, global_total_reqs=1, global_unique_ips=1, rolling_timestamps=None)` imzasına isteğe bağlı `rolling_timestamps` (istemcinin son 24 saniyelik istek zaman damgaları) eklenir.
  - `cv` (indeks 4) ve `beacon_score` (indeks 5), varsa `rolling_timestamps` üzerinden, yoksa mevcut pencere zaman damgalarından hesaplanır (`len(intervals) >= 4` şartı 24 saniyelik geçmişte `0.8s` ve `1.6s` C2 akışlarında eksiksiz sağlanır).
  - Hem `observer.py` (`BehaviorTracker`) hem de `simulation/pipeline/dataset_builder.py` aynı fonksiyonu aynı kayan pencere mantığıyla çağırır → **sıfır eğitim-canlı uyumsuzluğu (zero train-serve skew)**.
* **Güncellenmiş 24 Öznitelik Vektörü (`agents/ml/features.py`):**
  - İndeks `9`: `status_403_ratio` yerine **`status_408_ratio`** konur (`408 Request Timeout` Slowloris sinyali; `403` zaten bizim kendi `deny` kuralımızın sonucu olduğundan saldırı özniteliği olarak yanıltıcıydı).
  - `SENSITIVE_PREFIXES`: Var olmayan `/auth/tokens` temizlenir; gerçek hassas yollar (`/orders/export`, `/.env`, `/.git`, `/admin`, `/actuator`, `/wp-config`, `/swagger`, `/v2/api-docs`, `/backup.sql`, `/database.sql`, `/dump.sql`, `/server-status`) korunur.

### 3.2. Katman 2 — CyberHybridNet ve Toplu (Batch) Teşhis Motoru
* **Dürüst Mimari Adı (`agents/ml/model.py`):**
  - `1D-CNN (2x Conv1d + BatchNorm + GELU + Dropout)` → `2-Katmanlı BiLSTM` → **`Single-Head Additive Temporal Attention`** → `Dense Classifier`.
* **6 Kanonik Sınıf (`CLASS_NAMES`):**
  - `["NORMAL", "FLASH_CROWD", "L7_DOS", "BRUTE_FORCE", "WEB_SCAN", "C2_EXFIL"]`
* **Toplu (Batch) Değerlendirme (`ml/inference.py` + `diagnostician.py`):**
  - `DLInferenceEngine.predict_batch(sequences: np.ndarray)` metodu `[K, 8, 24]` tensörünü **tek ileri geçişte** değerlendirir (`predict_sequence` bunun `K=1` özel durumu olarak ortak yardımcıyı kullanır).
  - `DiagnosticianAgent.analyze_window(current_window, traffic_summary)`:
    1. Allowlist dışı tüm aktif istemcilerin sekanslarını toplar (ve/veya dışarıdan `candidate_ip` bazlı çağrı için geriye uyumlu `analyze()` sarmalayıcısını korur).
    2. Her istemci için `IndictmentReport` üretir.
    3. Tehdit tespit edilen tüm IP'leri önem sırasıyla (`C2_EXFIL` > `L7_DOS` > `BRUTE_FORCE` > `WEB_SCAN`) döndürür; hiç tehdit yoksa pencerenin genel durumuna göre `FLASH_CROWD` veya `NORMAL` döner.
  - **Sınıf → Aday Eylem Eşlemesi:**
    - `NORMAL`, `FLASH_CROWD` → `observe`
    - `L7_DOS`, `BRUTE_FORCE`, `WEB_SCAN` → `block_at_gateway`
    - `C2_EXFIL` → `isolate`

### 3.3. Katman 3 — Guardrail Denetçisi ve Müdahale Planlayıcısı
* **`verifier.py` ve `responder.py`:**
  - Eski LLM fallback/parse kontrolleri (`LLM_ERROR`, `STEP_LIMIT`, `MISSING_DECISION_FIELD`, `critic_verdict`) kaldırılır; yerine net model/denetim alanları (`verdict`, `approved_action`, `guardrail_checks`) kalır.
  - **Kırmızı Çizgi Koruması:** Allowlist'teki adresler (`gateway`, `nginx-gateway`, `auth-service`, `order-service`, `payment-service`, `cyber-simulation`, `127.0.0.1`, `::1`, `localhost`) her koşulda `VETOED` edilir.
  - **Güven Kapısı:**
    - `confidence >= 0.82`: `APPROVED` (tam eylem, `TTL=30s`)
    - `0.65 <= confidence < 0.82`: `DOWNGRADED` → `rate_limit` (`TTL=30s`)
    - `confidence < 0.65`: `DOWNGRADED` → `observe`
  - **Çoklu Tehdit Planlama:** Bir pencerede birden fazla tehdit IP'si yakalanırsa (ör. `ddos_http_flood_k6` 10 IP ile vuruyorsa), `ResponderAgent` her biri için bağımsız olarak `VerifierAgent.audit(...)` çalıştırır ve onaylanan tüm `ActionProposal` listesini icraya gönderir.

### 3.4. Katman 4 — İcra Motoru, Durum ve FastAPI Servisi
* **`executor.py`:**
  - `system_state.quarantine_ip` bug'ı → `system_state.add_quarantine` olarak düzeltilir.
  - Eski `attacker-container` kontrolü kaldırılır; yalnızca gerçek konteyner IP/ad eşleşmesi + `block_ip` ile gateway perimeter savunması yapılır.
* **`state.py`:**
  - Eksik `Optional` import eklenir; kullanılmayan `get_memory_summary()` kaldırılır.
  - `is_alarm_active` canlı döngüde aktif tehdit algılandığında `True`, sakin pencerede `False` yapılarak **baseline poisoning koruması** gerçekten çalıştırılır.
* **`main.py`:**
  - `run_pipeline_cycle`: Çoklu tehdit listesini değerlendirir, tüm onaylı eylemleri icra eder ve `system_state.is_alarm_active` bayrağını günceller.
  - `/api/simulation/attack`: Yeni 13 senaryoya uyumlu `scenario_map` (`dos`, `ddos`, `slowloris`, `bruteforce`, `stuffing`, `spray`, `scan`, `owasp`, `sqlmap`, `c2`, `c2_stealth`, `flash_crowd`).

---

## 4. Eğitim Boru Hattı Hazırlığı (`agents/ml/train.py` — Adım 3 Öncesi Kod Temizliği)

Modeli eğitmeden önce `train.py` içine şu iyileştirmeler eklenir:
1. **Deterministik Tekrarlanabilirlik:** `torch.manual_seed(42)` + `np.random.default_rng(42)`.
2. **Şema Doğrulama:** Eğitim başlangıcında `train.npz` içindeki `class_names` ile `agents.ml.model.CLASS_NAMES` birebir karşılaştırılır; uyumsuzlukta hata verilir.
3. **Kalibre Güven Skorları:** `CrossEntropyLoss(weight=class_weights, label_smoothing=0.05)` ile aşırı özgüvenli (%99.99) yanlış tahminlerin önüne geçilir; böylece `0.65` ve `0.82` güven kapısı eşikleri gerçekçi ayrım yapar.
4. **Sıfır Sızıntı & Erken Durdurma:** Z-score (`norm_stats.npz`) yalnızca `train.npz` üzerinden hesaplanır. Checkpoint içine `class_names` ve `feature_names` de kaydedilir.
5. **Senaryo / Hold-Out Kırılımlı Rapor:** `training_report.json` çıktısına `test.npz` genel metriklerinin yanında her senaryo (özellikle `dos_slowloris_slowhttptest`, `bruteforce_password_spray`, `scan_sqli_sqlmap`, `c2_stealth_exfil`) için ayrı **Accuracy / Recall** tablosu eklenir.

---

## 5. Adım 2 Değişiklik Listesi (Kodlamaya Geçiş İçin)

- **`agents/config.py`, `agents/models.py`, `agents/state.py`, `agents/security.py`**
- **`agents/behavior.py`, `agents/observer.py`, `agents/diagnostician.py`, `agents/verifier.py`, `agents/responder.py`, `agents/executor.py`, `agents/main.py`**
- **`agents/ml/features.py`, `agents/ml/model.py`, `agents/ml/inference.py`, `agents/ml/train.py`, `agents/ml/test_live_pipeline.py`**
- **`simulation/pipeline/dataset_builder.py`** *(kayan pencere `rolling_timestamps` parametresini eğitim verisinde de canlıdaki gibi beslemek için)*
- **`tests/*.py`** *(yeni 6 sınıf, çoklu IP batch teşhis, 408 Slowloris, kayan pencere C2 beaconing testleri + tüm repo `ruff check` temizliği)*
