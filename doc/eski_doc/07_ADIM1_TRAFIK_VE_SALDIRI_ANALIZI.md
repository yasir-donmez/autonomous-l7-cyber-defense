# 1. Aşama Teknik Analiz ve Tasarım Belgesi: Trafik ve Saldırı Kaynakları
## Diyagram 1 (1. Sütun) → Doğrulanmış Kod Mimarisi, Log İzleri ve Diyagram 2 Veri Kaynağı

> **Belge Durumu:** Son Hal (Kod Eksiklikleri Giderildi ve Doğrulandı)  
> **İlişkili Genel Şema:** [genelDiyagram_v2.drawio](../diagram/genelDiyagram_v2.drawio)

---

## 1. Kapsam ve İncelenen Bileşenler

Bu belge, sistemin **1. Trafik ve Saldırı Kaynakları** katmanının kaynak kodla birebir doğrulanmış teknik yapısını, ağ geçidi (`access.json.log`) üzerinde bıraktığı gerçek izleri ve **24 öznitelik çıkarımına** olan doğrudan etkisini tanımlar:

* **Meşru Trafik Simülatörü:** `simulation/v2/normal_traffic.py`
* **Senaryo Yürütücü ve Sürücüler:** `simulation/v2/scenario_runner.py`, `simulation/v2/drivers/*.py` (`python_driver.py`, `k6_driver.py`, `hydra_driver.py`, `ffuf_driver.py`, `slowhttp_driver.py`, `sqlmap_driver.py`)
* **Senaryo Tanımları (14 YAML):** `simulation/v2/scenarios/*.yaml`
* **Ağ Geçidi ve Loglama:** `gateway/nginx.conf`
* **Mikroservis Uç Noktaları:** `services/auth_service/main.py`, `services/order_service/main.py`, `services/payment_service/main.py`
* **Gözlemci ve Öznitelik Çıkarımı:** `agents/observer.py`, `agents/behavior.py`, `agents/ml/features.py`

---

## 2. Meşru Müşteri Trafiği (Bölüm 1.a — 5 Kullanıcı Profili)

`simulation/v2/normal_traffic.py` modülü `BENIGN_IP_POOL` (`198.51.100.10–54`) üzerinden `X-Forwarded-For` başlığıyla gerçekçi müşteri trafiği üretir:

| # | Profil (Persona) | Ağırlık / Mod | Ürettiği HTTP İstek Akışı | Beklenen HTTP Durumu | `access.json.log` İzi |
|---|---|---|---|---|---|
| 1 | **Vitrin Gezen** (`window_shopper`) | Normal (%60) | `GET /orders` → `1.5–3.5s` bekleme → `GET /orders` | `200 OK` | Düşük RPS, farklı tarayıcı UA, ~1 KB yanıt |
| 2 | **Aktif Alıcı** (`active_buyer`) | Normal (%25) | `POST /auth/login` (JWT alır) → `GET /orders` → `POST /orders` (`Authorization: Bearer <token>`) | `200 OK` | `POST /auth/login` (`200`), `POST /orders` (ödeme servisini tetikler) |
| 3 | **Sakar Kullanıcı** (`imperfect_user`) | Normal (%8) | `GET /orders` → `1–2s` → `GET /orders/outdated-item-<100..999>` | `200` + `404` | Düşük oranlı doğal `404` gürültüsü |
| 4 | **Meşru Altyapı Botu** (`benign_bot`) | Normal (%7) | `GET /health` (`Prometheus/2.45.0`, `Docker-Healthcheck/1.0`, `Googlebot-Image/1.0`) | `200 OK` | `/health` erişimleri artık loglanıyor (`nginx.conf` düzeltildi) |
| 5 | **Meşru İzdiham** (`flash_crowd_shopper`) | `flash_crowd` | `30–35` IP'den eşzamanlı sürekli `GET /orders` (`0.15–0.45s` bekleme) | `200 OK` (%100) | Yüksek toplam RPS, `≥25–35` tekil kaynak IP, hata oranı `≈ 0` |

---

## 3. Çok Vektörlü L7 Saldırılar, Gerçek Araçlar ve Log İzleri (Bölüm 1.b)

### 3.1. Saldırı Kategorileri ve Kullanılan Araçlar / Senaryolar

| Saldırı Sınıfı | Alt Vektörler ve Araçlar (`12` Saldırı YAML'ı) | IP Havuzu | Hedef & İstek Yapısı | `access.json.log` Üzerindeki Teknik İz | Beslenen Ana Öznitelikler |
|---|---|---|---|---|---|
| **L7 DoS** | • **Dalgalı HTTP Flood + Cache-Buster** (`dos_pulsating.yaml` / `python_custom`)<br>• **Yüksek Hızlı HTTP Flood** (`dos_k6_flood.yaml` / `k6`)<br>• **Slowloris Soket Tüketme** (`dos_slowhttptest.yaml` / `slowhttptest` + Python Slowloris yedeği) | `203.0.113.80–99` | • `POST/GET /orders?_cb=<hex>!$<n>`<br>• `GET /orders`<br>• Kısmi/yavaş HTTP başlıkları (`client_header_timeout 5s`) | • Yüksek `msec` sıklığı (75–80+ RPS)<br>• `?_cb=` parametreleri ile yüksek URI entropisi<br>• Yüksek `POST` oranı (%45)<br>• Yavaş bağlantılarda `408` ve yüksek `request_time` / `5xx` | `req_rate`, `peak_5s`, `post_ratio`, `global_ip_share`, `avg_latency`, `status_5xx_ratio` |
| **Kaba Kuvvet (Brute-Force)** | • **SQLi Auth Bypass + Brute-Force** (`bruteforce_sqli.yaml` / `python_custom`)<br>• **Dağıtık Parola Püskürtme** (`bruteforce_spray.yaml` / `python_custom`)<br>• **Form Tabanlı Parola Kırma** (`bruteforce_hydra.yaml` / `hydra`) | `198.51.100.70–99` | • `POST /auth/login` (JSON veya form-urlencoded)<br>• Spray: sabit şifreleri tüm hesaplara dener<br>• SQLi: `admin' OR '1'='1'--`, `UNION SELECT` yükleri | • `POST /auth/login` yığılması<br>• Yoğun `status: 401` yanıtları<br>• `request_body` içinde SQLi kalıpları (`UNION SELECT`, `OR 1=1`)<br>• Değişken jitter & UA rotasyonu | `status_401_ratio`, `post_ratio`, `sqli_score_max`, `req_rate`, `inter_arrival_mean` |
| **Zafiyet Tarama (Scanning)** | • **OWASP Zafiyet Probları** (`scanning_owasp.yaml` / `python_custom`)<br>• **Yüksek Hızlı Dizin Fuzzing** (`scanning_ffuf.yaml` / `ffuf`)<br>• **Otomatik SQLi Tarama** (`scanning_sqlmap.yaml` / `sqlmap`)<br>• **Agresif API Kazıma** (`api_scraping_sample.yaml` / `python_custom`) | `192.0.2.79–114` | • `/.env`, `/.git/config`, `/admin/backup.sql`<br>• `/orders/../../../../etc/passwd`<br>• `?id=1' UNION SELECT...`, `?search=<script>...`<br>• `/orders?page=N&limit=100` (API kazıma) | • Çok sayıda tekil `request_uri`<br>• Yüksek `status: 404` oranı<br>• URI içinde SQLi, XSS, Path Traversal imzaları<br>• Hassas uç nokta erişim denemeleri (`/auth/tokens`) | `status_404_ratio`, `unique_paths_ratio`, `unique_404_ratio`, `sqli_score_max`, `xss_score_max`, `traversal_score_max`, `special_char_ratio_avg` |
| **Zararlı Yazılım (Malware)** | • **C2 Beaconing + Veri Sızdırma** (`malware_c2_exfil.yaml` / `python_custom`, `0.75s`)<br>• **Düşük Hızlı Gizli C2** (`malware_c2_stealth.yaml` / `python_custom`, `1.5s`) | `172.28.0.50–79` | • `GET /orders?beacon=heartbeat&token=<32hex>&step=<n>`<br>• Her 3 adımda `GET /orders/export`<br>• Her 5 adımda `GET /auth/tokens` | • Sabit/düşük jitter `msec` aralığı (`CV < 0.12`)<br>• `HostTelemetry/1.0` User-Agent<br>• `/orders/export` yanıtında `35–45 KB` `bytes_sent`<br>• Rastgele 32-hex `token` ile yüksek URI entropisi | `cv`, `beacon_score`, `avg_bytes_sent`, `sens_hits_norm`, `uri_entropy_avg` |

---

## 4. `access.json.log` Gerçek Kayıt Şeması (`gateway/nginx.conf`)

Ağ geçidi her HTTP isteğini tek satır JSON olarak yazar (`log_format json_analytics escape=json`):

```json
{
  "msec": "1732534201.412",
  "time_local": "2026-11-25T11:30:01+00:00",
  "remote_addr": "198.51.100.70",
  "x_forwarded_for": "198.51.100.70",
  "request_method": "POST",
  "request_uri": "/auth/login",
  "status": 401,
  "body_bytes_sent": 30,
  "bytes_sent": 182,
  "request_time": 0.008,
  "upstream_response_time": "0.007",
  "http_user_agent": "Mozilla/5.0 ...",
  "request_body": "{\"username\": \"admin' OR '1'='1'--\", \"password\": \"...\"}"
}
```

---

## 5. Kapatılan Kod Eksiklikleri ve Doğrulama Özeti

İnceleme sonrasında tespit edilen tüm eksiklikler kapatılmıştır:

1. **`/health` Loglama (`gateway/nginx.conf`):** `access_log off;` kaldırıldı; `benign_bot` (`Prometheus`, `Docker-Healthcheck`, `Googlebot-Image`) istekleri artık `access.json.log` içine yazılıyor.
2. **Aktif Alıcı JWT Akışı (`simulation/v2/normal_traffic.py`):** `auth_service`'in döndürdüğü `"token"` anahtarı okunacak şekilde düzeltildi (`Authorization: Bearer <token>` gönderimi aktif).
3. **POST Gövdesi Loglama ve SQLi/XSS/Traversal Denetimi (`gateway/nginx.conf`, `agents/observer.py`, `agents/behavior.py`, `agents/ml/features.py`):** Nginx formatına `"request_body":"$request_body"` eklendi (`client_max_body_size 64k`); Gözlemci ve `extract_step_features` artık hem URI hem de `request_body` üzerinde imza skoru çıkarıyor.
4. **Slowloris Timeout (`gateway/nginx.conf` + `python_driver.py`):** `client_header_timeout 5s; client_body_timeout 5s;` eklendi; ayrıca `slowhttptest` ikilisi bulunmadığında `PythonDriver._run_slowloris` gerçek kısmi başlık soketleri açıyor.
5. **Senaryo ve Sürücü Sadakati (`simulation/v2/drivers/python_driver.py`):**
   * `api_scraping_sample.yaml` artık `OWASP_SCAN_PATHS` yerine kendi hedefi olan `/orders?page=...` ve `Python-BotScraper/2.1` başlığıyla API kazıma yapıyor.
   * `bruteforce_spray.yaml` saf parola püskürtme (SQLi karıştırmadan), `bruteforce_sqli.yaml` ise SQLi + brute-force üretiyor.
   * `scanning_owasp.yaml` ve `malware_c2_stealth.yaml` (`1.5s`) / `malware_c2_exfil.yaml` (`0.75s`) hız ve aralık parametrelerine uyuyor.
6. **Gerçek Araç Sürücüleri (`hydra_driver.py`, `k6_driver.py`, `ffuf_driver.py`, `services/auth_service/main.py`):**
   * `auth_service` `/login` artık hem `application/json` hem de Hydra'nın kullandığı `application/x-www-form-urlencoded` gövdesini kabul ediyor.
   * `HydraDriver` içindeki `:` ayırıcı hatası giderildi; `K6Driver` (`--summary-export`) ve `FfufDriver` (`-mc all -of json`) artık sabit tahmin yerine araçların gerçek çıktı istatistiklerini okuyor.

**Doğrulama:** `python -m pytest -q --ignore=tests/test_auth_service.py` (**29 passed**) ve `python -m agents.ml.test_live_pipeline` (**7/7 senaryo PASSED**) çalıştırılarak doğrulandı. *(Not: `tests/test_auth_service.py` yerel Windows ortamındaki Starlette/FastAPI sürüm uyuşmazlığı nedeniyle atlandı; `services/auth_service/main.py` sözdizimi `py_compile` ile doğrulandı.)*

---

## 6. Diyagram 2 Tasarım Planı (`diagram/diyagram2_trafik_saldiri_log.drawio`)

Diyagram 1 (`genelDiyagram_v2.drawio`) ile aynı görsel dilde (koyu konturlu düz pastel SVG ikonlar + mevcut 4 AI saldırı ikonu, 14–19pt okunaklı tipografi, simetrik sütun ızgarası) hazırlanacak **Diyagram 2**, 1. katmanın iç detayını ve **saldırı → JSON log izi → öznitelik** köprüsünü 3 ana blokta gösterecek:

1. **Sol Blok — Kaynaklar ve Araçlar:**
   * **Meşru Trafik (5 Profil):** Vitrin Gezen (%60), Aktif Alıcı (JWT, %25), Sakar Kullanıcı (404, %8), Altyapı Botu (`/health`, %7), Flash Crowd (30+ IP).
   * **4 Saldırı Sınıfı + Gerçek Araçları:** L7 DoS (`k6`, `slowhttptest`, Dalgalı Flood), Kaba Kuvvet (`Hydra`, Password Spray, SQLi), Zafiyet Tarama (`ffuf`, `sqlmap`, OWASP, API Kazıma), Zararlı Yazılım (`C2 Beaconing`, `/orders/export` Sızıntı, Yanal Keşif).
2. **Orta Blok — Her Trafiğin `access.json.log` Kaydında Bıraktığı Özel İçerik:**
   * Gerçek JSON log alanları (`msec`, `request_method`, `request_uri`, `status`, `bytes_sent`, `request_time`, `http_user_agent`, `request_body`) üzerinden her satırda hangi saldırının **somut olarak hangi alanları değiştirdiği** örnek değerlerle gösterilecek.
3. **Sağ Blok — Öznitelik Çıkarımına Yansıma (24 Öznitelik Bağlantısı):**
   * Log izlerinin hangi sayısal sinyallere (`req_rate`, `cv / beacon_score`, `401/404/5xx` oranları, `sqli/xss/traversal` skorları, `avg_bytes_sent`, `uri_entropy`) dönüştüğü özetlenecek.
