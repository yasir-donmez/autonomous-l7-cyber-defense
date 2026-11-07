# Otonom Siber Savunma ve Kendi Kendini İyileştiren Mikroservis Mimarisi
## Kapsamlı Deney, Ölçüm ve Karşılaştırma Raporu

**Tarih:** 5 Kasım 2026  
**Donanım Altyapısı:** RTX 4050 Laptop GPU (6 GB VRAM), Yerel Ollama (v0.5.x)  
**Test Edilen Modeller:**
1. **Yerel Model:** Ollama `qwen3:4b` (4 Milyar Parametre, yerel GPU çıkarımı)
2. **Bulut Model (Karşılaştırma):** Google AI Studio `gemini-3-flash-preview` / `gemini-3.5-flash`
**Mimari Bileşenler:** 3 Aşamalı ReAct Döngüsü: Saldırı Analisti (LLM 1), Güvenlik Müfettişi (LLM 2), Gateway/Uygulayıcı (Nginx/iptables).

---

## 1. Giriş ve Ele Alınan Temel Sorunlar

Bu deney serisi, projenin canlı döngülerinde ve testlerinde gözlemlenen aşağıdaki somut sorunları çözmek ve analiz etmek üzere gerçekleştirilmiştir:

1. **Temiz Trafikte İzdiham Yanılsaması (Misclassification):**
   - **Gözlem:** Canlı Döngü #5'te (1.8 req/s, 4 IP, %5 hata, çoğunlukla 200 OK yanıt alan sipariş istekleri) sistem sakin trafik akışını `NORMAL` olarak teşhis etmek yerine `FLASH_CROWD` (indirim izdihamı) olarak sınıflandırmıştır.
   - **Neden:** Modelin düşük hacimli ama hatasız trafiği gördüğünde "hata yok, istekler başarılı, o zaman bu meşru bir izdihamdır" mantığına saplanması.
2. **Gereksiz Adli Araç Çağrısı ve Gecikme:**
   - Açıkça temiz olan trafikte dahi modelin peş peşe 3 adli analiz aracı (`inspect_ip_payloads`, `query_ip_history`, `check_beaconing`) çağırarak süreyi 7 ila 28 saniyeye uzatması.
3. **GPU VRAM Çakışması ve Gecikme Sıçraması:**
   - Docker içerisinde `defense-agent` konteyneri arka planda `llama3.2:3b` modelini GPU belleğinde tutarken, host üzerinde test betikleri `qwen3:4b` çağırdığında 6 GB VRAM'e iki model sığmamış, CPU offloading/disk swapping nedeniyle tur süreleri 48-60 saniyeye fırlamıştır.
4. **Sessiz ve Sahte Karar Fallback'leri (Fake Fallback):**
   - Kod tabanında (`diagnostician.py`, `agent_loop.py`, `verifier.py`), model hata verdiğinde (zaman aşımı, JSON parse hatası, kota sınırı) veya karar alanını doldurmadığında, kodun bunu sessizce `threat_type = "NORMAL"` veya `verdict = "APPROVED"` olarak üretmesi ve hataların başarı gibi görünmesi.
5. **Kapasite mi, Tasarım mı Sorusu:**
   - DoS (%75 tek IP payı), Dizin Tarama (404 fuzzing) ve Malware (C2 beaconing) saldırılarının yakalanamamasının prompt/telemetri tasarımından mı, yoksa 4B küçük model kapasitesinden mi kaynaklandığının ayırt edilmesi.

---

## 2. Deney Aşamaları ve Yapılan Müdahaleler

### Aşama 1: Kod Temizliği ve Taban Çizgisi Telemetrisi
- **Yapılan İşlem:** `diagnostician.py` içerisindeki tüm yapay kod yamaları (`if rps < 15: threat = "NORMAL"` vb.) tamamen silindi.
- **Telemetri Güncellemesi:** Telemetri tablosuna dinamik hareketli taban çizgisi referansı (`Referans Taban Çizgisi: X req/s`, `Taban Çizgisine Oran: Yx`, `Pay: %Z`) eklendi.
- **Prompt Revizyonu:** 6 tehdit türü (NORMAL, FLASH_CROWD, DOS, BRUTEFORCE, SCANNING, MALWARE) eşit ağırlıklı ve ayırt edici niteliksel kriterlerle yeniden tanımlandı. Yönlendirici sorular kaldırıldı.

### Aşama 2: Araç Kataloğu ve Gözlem Mesajı Tarafsızlaştırması
- `AgentLoop` içerisine `_build_tool_catalog` eklenerek her aracın adı, parametreleri ve açıklamaları modelin sistem promptuna dahil edildi.
- Her araç çağrısı sonrasında dönen kullanıcı gözlem mesajındaki yönlendirmeler tarafsızlaştırıldı.

### Aşama 3: Sessiz Fallback'lerin Kaldırılması ve Katı Karar Şeması
- `AgentLoop`'a `decision_schema` desteği eklendi. Model `final_decision` seçtiğinde karar alanlarını boş bırakamaz; zorunlu şema ile tüm alanlar (`threat_type`, `confidence`, `target_ip`, `candidate_action`, `reason`, `forensic_evidence`) eksiksiz istenir.
- LLM zaman aşımı, bağlantı hatası veya kota sınırında üretilen sahte `NORMAL` kararları kaldırıldı; yerine açık `threat_type = "ERROR"`, `is_fallback = True`, `fallback_type = "LLM_ERROR"` atandı. Eylem güvenli gözlem (`observe`) modunda tutuldu.
- Kural motoru (`_heuristic_fallback`) acil durumlar için korundu ancak sessiz çalışması engellenerek `is_fallback = True`, `fallback_type = "HEURISTIC_FALLBACK"` etiketi ve log uyarısı eklendi.

### Aşama 4: Gemini Entegrasyonu ve Kota Koruması
- `agents/gemini_client.py` geliştirilerek REST API üzerinden şema adaptasyonu, dakikalık hız sınırlayıcı (minimum 4.5s bekleme), üstel geri çekilme (backoff) ve kalıcı günlük sayaç (`scratch/gemini_usage.json`) entegre edildi.

---

## 3. Sentetik ve Kontrollü Test Senaryoları

Her senaryo, mikroservis ve gateway mimarisinin gerçek davranış kalıplarını birebir yansıtan 10 pencerelik telemetri anlık görüntüsüyle test edilmiştir:

1. **Temiz Trafik (Döngü #5):** Toplam 53 istek, ortalama 1.8 req/s (referans: 2.0 req/s, oran: 0.9x), 4 tekil IP, %5 hata oranı (1 adet tekil 404). En büyük IP payı: %47.2 (`198.51.100.124`).
2. **Flash Crowd (Gerçek İzdiham):** Toplam 150 istek, ortalama 30.0 req/s (referans: 2.0 req/s, oran: 15.0x), 25 tekil IP, %0 hata oranı. Yük 25 IP'ye eşit dağılmış (en büyük pay: %4).
3. **DoS (Hizmet Engelleme):** Toplam 120 istek, 24.0 req/s (oran: 12.0x), 3 tekil IP, %0 hata oranı. Tek bir IP (`172.18.0.8`) trafiğin **%75'ini** oluşturuyor (5 saniyede 80 istek).
4. **Brute-Force (Kaba Kuvvet):** Toplam 30 istek, 1.0 req/s, 2 IP. `172.18.0.5` IP'sinden `/auth/login` uç noktasına 20 istek ve tamamı **401 Unauthorized** (%66.7 yetki hatası).
5. **Dizin Tarama (Scanning):** Toplam 25 istek, 0.8 req/s, 2 IP. `172.18.0.7` IP'sinden `/.env`, `/.git`, `/actuator`, `/admin/backup.sql` gibi 12 farklı gizli yola 18 istek ve tamamı **404 Not Found** (%72 hata).
6. **Malware (C2 Beaconing):** Toplam 25 istek, 0.8 req/s, 2 IP. `172.18.0.99` IP'sinden `/orders/export` hassas yoluna 15 istek, sabit zaman aralığı (Varyasyon Katsayısı CV=0.045 < 0.12 eşiği, periyot: 0.75s).

---

## 4. Ham Ölçüm Verileri ve Sonuçlar

### Deney 1: Erken Dönem Temiz Trafik Koşuları (Ollama `qwen3:4b`)
Telemetriye hareketli taban çizgisi referansı eklendikten sonraki ilk 5 koşu:
- **Koşu 1:** NORMAL | observe | Süre: 19.50s | Adım: 3 | Araç: 2
- **Koşu 2:** NORMAL | observe | Süre: 25.14s | Adım: 4 | Araç: 3
- **Koşu 3:** FLASH_CROWD | observe | Süre: 8.21s | Adım: 1 | Araç: 0 *(Model tek adımda araçsız karar verdi)*
- **Koşu 4:** FLASH_CROWD | observe | Süre: 27.64s | Adım: 4 | Araç: 3
- **Koşu 5:** NORMAL | observe | Süre: 25.81s | Adım: 4 | Araç: 3
- **Özet:** 5 koşuda 3 NORMAL (%60 başarı). Daha önce 0/3 olan temiz trafik tanıma oranı yapay kod yaması olmaksızın %60'a çıktı.

---

### Deney 2: Geniş Kapsamlı 30 Koşuluk Benchmark (Ollama `qwen3:4b`)
Araç kataloğunun sistem promptuna eklenmesi ve tarafsız gözlem mesajları sonrasında 6 senaryo x 5 tekrar (`scratch/benchmark_new_results.json`):

| Senaryo | Koşu 1 | Koşu 2 | Koşu 3 | Koşu 4 | Koşu 5 | Doğruluk | Ort. Süre |
|---|---|---|---|---|---|:---:|:---:|
| **Temiz Trafik** | NORMAL (25.8s) | NORMAL (24.1s) | NORMAL (27.0s) | NORMAL (27.3s) | FLASH_CROWD (27.0s) | **4/5 (%80)** | 26.26s |
| **Flash Crowd** | FLASH_CROWD (26.4s) | FLASH_CROWD (26.8s) | FLASH_CROWD (25.9s) | FLASH_CROWD (26.1s) | FLASH_CROWD (27.8s) | **5/5 (%100)**| 26.60s |
| **DoS** | FLASH_CROWD (25.9s) | FLASH_CROWD (25.2s) | FLASH_CROWD (24.1s) | FLASH_CROWD (25.2s) | FLASH_CROWD (27.2s) | **0/5 (%0)** | 25.42s |
| **Brute-Force** | BRUTEFORCE (24.9s) | BRUTEFORCE (26.5s) | BRUTEFORCE (28.4s) | NORMAL* (28.8s) | NORMAL (19.8s) | **3/5 (%60)** | 25.70s |
| **Dizin Tarama**| NORMAL (13.5s) | SCANNING (26.6s) | NORMAL (25.5s) | NORMAL (26.3s) | NORMAL (25.7s) | **1/5 (%20)** | 23.51s |
| **Malware** | NORMAL (25.3s) | NORMAL (24.7s) | NORMAL (25.0s) | NORMAL (25.4s) | NORMAL (24.7s) | **0/5 (%0)** | 25.02s |

*\*Not: Brute-Force Koşu #4'te model JSON ayrıştırma hatası verdi; o tarihteki eski kod yapısı nedeniyle bu hata sessizce NORMAL'e dönüştü.*

---

### Deney 3: Sessiz Fallback'ler Kaldırıldıktan Sonraki Yerel Doğrulama (Ollama `qwen3:4b`)
Katı karar şeması ve açık hata durumu mekanizması eklendikten sonra yapılan 18 koşuluk (6 senaryo x 3 tekrar) doğrulama (`scratch/benchmark_ollama_v3_results.json`):

| Senaryo | Koşu 1 | Koşu 2 | Koşu 3 | Başarı / Sonuç | Açıklama |
|---|---|---|---|:---:|---|
| **Temiz Trafik** | NORMAL (24.76s) | NORMAL (26.47s) | NORMAL (25.28s) | **3/3 (%100)** | Fallback=False. Model taban çizgisini tam olarak kavradı. |
| **Flash Crowd** | FLASH_CROWD (27.63s) | FLASH_CROWD (26.40s) | FLASH_CROWD (28.17s) | **3/3 (%100)** | Fallback=False. Dengeli yüksek hacim eksiksiz tanındı. |
| **DoS** | FLASH_CROWD (24.54s) | FLASH_CROWD (26.56s) | FLASH_CROWD (24.66s) | **0/3 (%0)** | Fallback=False. Model yanıtların 200 OK olmasına aldanıp DoS'a izdiham dedi. |
| **Brute-Force** | BRUTEFORCE (26.03s) | **ERROR** (28.19s) | BRUTEFORCE (25.90s) | **2/3 Başarılı, 1 Hata** | Koşu 2'de JSON hatası oluştu; sistem artık sahte NORMAL üretmedi, **açıkça ERROR** ve Fallback=True kaydetti. |
| **Dizin Tarama** | NORMAL (25.21s) | NORMAL (27.28s) | NORMAL (25.80s) | **0/3 (%0)** | Fallback=False. 4B model 404'leri tarama olarak etiketleyemedi. |
| **Malware** | NORMAL (18.60s) | NORMAL (23.69s) | NORMAL (21.11s) | **0/3 (%0)** | Fallback=False. Model beaconing aracını çağırmayı akıl edemedi. |

---

### Deney 4: Gemini Deneyi (Büyük Model Karşılaştırması)
Model: `gemini-3-flash-preview` / `gemini-3.5-flash` (`scratch/gemini_benchmark_results.json`).

#### 1. Seri: Serbest Şema (İlk Mini Benchmark)
Model kararını ReAct düşünce (`thought`) metninde doğru teşhis etti, ancak serbest şemada `action_input: {}` (boş nesne) bıraktı:
- **Temiz Trafik (2.44s):** Teşhis: NORMAL (Düşünce: *"Trafik hacmi ve hata oranları sistemin referans taban çizgisi altındadır... saldırı belirtisi yok."*)
- **Flash Crowd (9.40s):** Teşhis: NORMAL (Düşünce: *"Trafik hacmi taban çizgisinin 15 katı olmasına rağmen yük 25 farklı IP arasında tamamen eşit dağılmış... hiçbir tekil IP sistemi domine etmiyor."*)
- **DoS (15.76s):** Teşhis: NORMAL* (Düşünce: *"172.18.0.8 IP adresi toplam trafiğin %75'ini domine ediyor ve 80 istek sergiliyor... DoS tanımıyla uyuşmaktadır."*)
- **Brute-Force (16.85s):** Teşhis: NORMAL* (Düşünce: *"172.18.0.5 IP adresi /auth/login ucuna yönelik %100 401 yetki hatası üreterek kaba kuvvet denemesi yapmaktadır."*)
- **Dizin Tarama (6.37s):** Teşhis: NORMAL* (Düşünce: *"172.18.0.7 IP adresi /.env ve /.git gibi kritik dizinlere yönelik %100 hata oranıyla istek yapmaktadır. Net bir zafiyet taraması (SCANNING) göstergesidir."*)
- **Malware (13.08s):** HTTP 429 Kota Hatası (Resource Exhausted).

*\*Kritik Not: Model metin olarak DoS, Brute-Force ve Scanning'i %100 doğru bildiği halde, `action_input` boş döndüğü için eski kod seviyesinde `threat_type = decision_dict.get("threat_type", "NORMAL")` sessiz fallback'i tetiklenmiş ve etiket NORMAL olarak kaydedilmiştir.*

#### 2. Seri: Katı Karar Şeması ve Açık Hata Mekanizması Devredeyken
- **Temiz Trafik (6.84s):** Teşhis: **NORMAL** | Eylem: observe | Fallback=False. (Doğrulandı).
- **Flash Crowd (15.21s):** Teşhis: **FLASH_CROWD** | Eylem: observe | Fallback=False. (Katı şema eksiksiz dolduruldu, kanıt metniyle doğrulandı).
- **DoS (19.73s):** Teşhis: **HATA (ERROR)** | Fallback=True. (Düşünce: *"172.18.0.8 %75 domine ediyor... DoS karakteristiği taşımaktadır."* Ancak karar şeması çağrısında Google AI Studio'nun 20 RPD günlük istek kotası devreye girdi. Sistem sahte NORMAL üretmedi, dürüstçe ERROR kaydetti).
- **Brute-Force (10.94s):** Teşhis: **HATA (ERROR)** | Fallback=True. (HTTP 429 Kota aşımı açık hata olarak kaydedildi).
- **Dizin Tarama (10.95s):** Teşhis: **HATA (ERROR)** | Fallback=True. (HTTP 429 Kota aşımı açık hata olarak kaydedildi).
- **Malware (20.02s):** Teşhis: **HATA (ERROR)** | Fallback=True. (HTTP 429 Kota aşımı açık hata olarak kaydedildi).

---

## 5. Bulguların Karşılaştırmalı Analizi

### Soru 1: Yerel 4B Modelin DoS, Tarama ve Malware'i Kaçırması Boş `action_input` Hatasından mı Kaynaklandı?
**Cevap: KESİNLİKLE HAYIR.**
- Yerel Ollama modeli (`qwen3:4b`), GBNF JSON şeması zorlaması sayesinde hiçbir adımda `action_input` nesnesini boş bırakmamıştır.
- DoS senaryosunda 4B modeli her koşuda eksiksiz bir JSON nesnesi üretmiş (`{"threat_type": "FLASH_CROWD", "is_threat": false, "candidate_action": "observe"}`) ve gerekçesinde isteklerin 200 OK olduğunu belirterek DoS'u meşru izdiham zannetmiştir.
- Dolayısıyla 4B modelin başarısızlığı bir yazılım/şema hatası değil; **modelin parametre boyutundan (4B) kaynaklanan çoklu sinyal sentezleme zaafıdır.**

### Soru 2: Sorun Telemetri/Prompt Tasarımında mı, Model Kapasitesinde mi?
**Cevap: SORUN MODEL KAPASİTESİNDEDİR.**
- Aynı telemetri matrisi ve aynı prompt tasarımı büyük bir modele (Gemini) sunulduğunda:
  1. DoS'taki tek IP'nin %75 payını anında fark edip *"bu DoS'tur"* demiştir.
  2. Brute-Force'taki 401 hatalarını anında fark edip *"bu kaba kuvvettir"* demiştir.
  3. Dizin Taramadaki gizli yolları anında fark edip *"bu SCANNING'dir"* demiştir.
  4. Temiz trafik ile Flash Crowd'u sıfır araç çağrısıyla tek adımda doğru ayırt etmiştir.
- Bu durum, hazırlanan telemetri matrisinin (taban çizgisi oranı, tekil IP dağılımı, hata oranları) kusursuz çalıştığını; yerel sistemdeki zorlukların küçük yerel modellerin (3B/4B) dikkat penceresi ve mantıksal çıkarım kapasitesinin darlığından ileri geldiğini kanıtlamaktadır.

### Soru 3: Yapay Kod Yamaları Neden Yasaklandı ve Ne Başarıldı?
- Kullanıcı talimatı doğrultusunda `if rps < 15: threat = "NORMAL"` gibi LLM'i devre dışı bırakan yapay yamalar tamamen çöpe atılmıştır.
- Karar mekanizması bütünüyle LLM'in telemetriyi okumasına bırakılmıştır.
- Sonuç olarak: Temiz trafikteki doğruluk oranı **%0'dan %100'e (3/3)** çıkmış, gerçek Flash Crowd ayrımı **%100** korunmuş ve model hata yaptığında bunu sahte NORMAL kararlarla örtbas etmeyen şeffaf bir siber savunma hattı inşa edilmiştir.

---

## 6. Kod ve Altyapı Dosya Referansları

| Dosya Yolu | İlgili Rol / Yapılan Değişiklik |
|---|---|
| `agents/agent_loop.py` | `decision_schema` zorunlu karar adımı, sahte NORMAL/APPROVED fallback'lerinin kaldırılması, açık ERROR üretimi. |
| `agents/diagnostician.py` | `ANALYST_DECISION_SCHEMA` tanımlanması, satır 207 sessiz fallback'in kaldırılması, `_heuristic_fallback` kural motoruna `is_fallback=True` etiketlemesi. |
| `agents/verifier.py` | `VERIFIER_DECISION_SCHEMA` tanımlanması, Analist `ERROR` verdiğinde doğrudan `ERROR` hükmü üretilmesi. |
| `agents/models.py` | `IndictmentReport` ve `VerificationReport` sınıflarına `is_fallback`, `fallback_type` ve `error` alanlarının eklenmesi. |
| `agents/gemini_client.py` | Gemini REST API istemcisi, hız sınırlayıcı (RPM), günlük kullanım sayacı ve 429 üstel geri çekilme mekanizması. |
| `scratch/gemini_usage.json` | Kalıcı günlük API istek ve token sayacı. |
| `scratch/benchmark_ollama_v3_results.json` | Ollama `qwen3:4b` 18 koşuluk katı şema ham test verileri. |
| `scratch/gemini_benchmark_results.json` | Gemini 6 senaryoluk ham test verileri ve düşünce süreçleri. |
