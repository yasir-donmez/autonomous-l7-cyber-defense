# 🤖 Otonom Savunma Ajanları, JSON ReAct Döngüsü ve Sistem İstemleri (Dual-LLM Actor-Critic, Strict Schemas & Bounded Autonomy)

Bu doküman; projede görev yapan otonom siber savunma ajanlarının rollerini, **çoklu LLM sağlayıcı desteğini (Ollama ve Google Gemini)**, **GBNF / OpenAPI şeması ile zorlanan JSON ReAct döngüsünü**, **iki aşamalı katı karar şeması (Strict Decision Schema) çıkarımını**, **çift LLM (Dual-LLM Actor-Critic) müzakere ve revizyon mekanizmasını**, kullanılan **sistem istemlerini (system prompts)**, **karar şemalarını**, **araç kayıtlarını (tools)** ve **sınırlandırılmış özerklik (bounded autonomy)** kırmızı çizgilerini detaylandırmaktadır.

---

## 1. Temel Mühendislik Felsefesi: JSON ReAct, Karar Şemaları ve Sınırlandırılmış Özerklik

Sistemde LLM'ler salt bir defalık metin üreten statik modeller değil, adli araçları dinamik olarak çağırıp sonuçlarını gözlemleyerek karar veren **otonom ReAct ajanlarıdır**:

1. **Çift LLM Sağlayıcı Desteği (Dual Provider):**
   - **Ollama (Varsayılan):** Lokal olarak GPU üzerinde koşan `qwen3:4b` (yedekler: `qwen2.5:3b`, `llama3.2:3b`). GBNF JSON Schema kısıtıyla çalışır.
   - **Google Gemini (Bulut / Karşılaştırma):** Google AI Studio REST API üzerinden `gemini-3-flash-preview` modeli (`GeminiClient`). OpenAPI uyumlu `responseSchema` ile yapılandırılmış çıktı üretir; istemci seviyesinde hız sınırlayıcı (RPM koruması, 4.5 sn minimum aralık) ve günlük kota bütçesi (`scratch/gemini_usage.json`) ile korunur.
2. **ReAct Şeması Zorlaması:** Model her adımda aşağıdaki formatta yanıt vermek zorundadır:
   - `thought`: Modelin hipotezi veya delil değerlendirmesi. **Düşünce her zaman eylemden önce gelir.**
   - `action`: Çağrılacak kayıtlı aracın adı veya döngüyü bitiren `final_decision`.
   - `action_input`: Araca gönderilecek parametreler veya nihai karar raporu.
3. **İki Aşamalı Katı Karar Çıkarımı (Strict Decision Schema):**
   - Model 'final_decision' eylemini seçtiğinde, `action_input` boş veya eksik alan içeriyorsa (küçük/önizleme modellerinde görülebilen boş `{}` durumu), döngü yapay varsayımlarla geçiştirilmez.
   - `decision_schema` (ANALYST_DECISION_SCHEMA veya VERIFIER_DECISION_SCHEMA) ile hedeflenmiş ikinci bir çıkarım çağrısı yapılarak zorunlu tüm alanlar eksiksiz temin edilir.
4. **Dürüst Hata ve Sınır Yönetimi (No Silent Fallback):**
   - Maksimum adım sınırına (`AGENT_MAX_STEPS = 4`) ulaşıldığında veya LLM bağlantı hatası oluştuğunda, sistem sessizce 'NORMAL' veya 'APPROVED' varsayımı yapmaz.
   - Açıkça `threat_type="ERROR"`, `verdict="ERROR"`, `is_fallback=True` ve ilgili `fallback_type` ('STEP_LIMIT', 'LLM_ERROR', 'MISSING_DECISION_FIELD') ile raporlanır.
   - Deterministik kural motoru (`_heuristic_fallback`) yalnızca donanım çökmesi veya geriye dönük test uyumluluğu için korunmuştur; her zaman `fallback_type="HEURISTIC_FALLBACK"` olarak işaretlenir.
5. **Çift LLM Müzakere ve Revizyon Döngüsü (2 Tur):**
   - **Tur 1:** Saldırı Analisti (LLM 1) iddiayı ve eylemi önerir; Güvenlik Müfettişi (LLM 2) denetler.
   - **Tur 2 (Revizyon):** Müfettiş veto ederse, veto gerekçesi Analist'e iletilir. Analist delilleri yeniden değerlendirip revize karar sunar; Müfettiş son kararı verir. İkna olmazsa sistem ihtiyat amaçlı `observe` (izle) moduna döner.
6. **Sınırlandırılmış Özerklik (Bounded Autonomy):** Kod seviyesinde karar verilmez; kod yalnızca sistemin kendi kendini imha etmesini engelleyen kırmızı çizgilerde (allowlist, blok taşkını önleme, IP formatı) devreye girer ve modele denetim geri bildirimi sunar.

```
┌─────────────────────────────────────────────────────────────────────────────────┐
│              SİSTEMİN CANLI AKIŞI (JSON ReAct & Bounded Autonomy)               │
├─────────────────────────────────────────────────────────────────────────────────┤
│ 1. GÖZLEM (3s Bağımsız): 100 pencerelik tampona yazar, özet üretir.            │
│          │                                                                      │
│          ▼ (Tetik veya 30s Rutin Zamanlayıcı)                                   │
│ 2. SALDIRI ANALİSTİ (LLM 1): ReAct Adımları (Düşünce ➔ Araç ➔ Gözlem ➔ Karar) │
│          │                                                                      │
│          ▼ (İddianame ve Eylem Teklifi)                                         │
│ 3. GÜVENLİK MÜFETTİŞİ (LLM 2): ReAct Denetimi (Allowlist, Servis Latansı, Veto)│
│          │                                                                      │
│          ├──► [VETO]: 2. Tur Revizyon (Analist Veto Gerekçesiyle Yeniden Düşünür│
│          │                                                                      │
│          ▼ [ONAY]                                                               │
│ 4. KIRMIZI ÇİZGİ KONTROLÜ (Kod): Allowlist + Max 5 Blok/Dk Denetimi             │
│          │                                                                      │
│          ▼ (Kırmızı Çizgi Aşılmadıysa)                                          │
│ 5. UYGULAYICI (Aktüatör): Nginx deny kuralı ve TTL karantinası (45 ms).        │
└─────────────────────────────────────────────────────────────────────────────────┘
```

---

## 2. Ajanların Gerçek Alet Çantası ([`agents/tools.py`](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/agents/tools.py))

Ajanlar ReAct döngüsünde kayıtlı araç fonksiyonlarını dinamik olarak çağırabilir:

### 🛠️ Saldırı Analisti Alet Çantası (`ANALYST_TOOLS`)
1. **`inspect_ip_payloads(ip: str, limit: int = 5)`**: Nginx ham erişim günlüğünden o IP'nin attığı en son istekleri (URL, method, durum kodu, User-Agent) çeker.
2. **`query_ip_history(ip: str, lookback_seconds: int = 30)`**: IP'nin son 30 saniyedeki pencere geçmişini tarar; yavaş ve sinsi DoS/brute-force saldırganlarını tespit eder.
3. **`check_service_latency(service_name: str)`**: Mikroservise HTTP ping atarak yanıt süresini (ms) ölçer ve sistemin baskı altında olup olmadığını anlar.
4. **`check_allowlist(target: str)`**: Hedefin korumalı altyapı bileşeni (`gateway`, `auth-service`, `order-service`, `payment-service`, `localhost`) olup olmadığını doğrular.
5. **`check_beaconing(ip: str)`**: IP'nin istekleri arasındaki zaman aralıklarını hesaplar. Düşük jitter (CV < %25) varsa C2 periyodik sinyali saptar. Meşru Locust ve sağlık izleme araçları için yanlış alarm korumalıdır.
6. **`check_data_volume(ip: str)`**: IP'nin çektiği toplam ve ortalama veri yanıt boyutunu (bytes) ölçer; taban çizgisinin katbekat üzerindeki veri sızdırma (exfiltration) hareketlerini tespit eder.
7. **`check_lateral_movement(ip: str)`**: IP'nin eriştiği mikroservis alanlarını ve tekil uç noktaları tarar; yanal keşif ve ağ içi yayılma girişimlerini saptar.
8. **`get_window_history(limit: int = 5)`**: Son pencerelerdeki genel trafik seyrini getirir.
9. **`get_current_window()`**: En güncel 3 saniyelik pencerenin ham telemetrisini döner.

### 🛠️ Güvenlik Müfettişi Alet Çantası (`VERIFIER_TOOLS`)
1. **`check_allowlist(target: str)`**: Hedefin korumalı altyapı bileşeni (`gateway`, `auth-service`, `order-service`, `payment-service`, `localhost`) olup olmadığını doğrular.
2. **`check_service_latency(service_name: str)`**: Mikroservise HTTP ping atarak yanıt süresini (ms) ölçer ve sistemin baskı altında olup olmadığını anlar.
3. **`check_beaconing(ip: str)`**: Periyodik sinyalin gerçek bir C2 mi yoksa meşru bir test aracı / izleme mi olduğunu bağımsız doğrular.
4. **`check_data_volume(ip: str)`**: Veri çekme hacminin gerçek boyutunu doğrular.
5. **`check_lateral_movement(ip: str)`**: Taranan servislerin sayısını ve kritiklik derecesini inceler.
6. **`inspect_ip_payloads(ip: str, limit: int = 5)`**: Analistin suçladığı IP'nin ham istek yüklerini ve başlıklarını bağımsız denetler.
7. **`query_ip_history(ip: str, lookback_seconds: int = 30)`**: Analistin suçladığı IP'nin geçmiş hareketlerini bağımsız olarak doğrular.
8. **`get_window_history(limit: int = 5)`**: Son pencerelerdeki genel trafik seyrini bağımsız inceler.
9. **`get_current_window()`**: En güncel pencere telemetrisini inceler.

---

## 3. Ajan 1: Gözlem Ajanı (Observer - Monitor)

- **Kaynak Dosya:** [`agents/observer.py`](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/agents/observer.py) & [`agents/main.py`](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/agents/main.py)
- **Rolü:** Sensör ve Veri Mühendisi.
- **Çalışma Şekli:** Bağımsız 3 saniyelik asenkron işçi (`observation_worker`). Ajanların karar sürecini beklemez; Nginx loglarını kesintisiz okur ve 100 pencerelik halka kuyruğa (`window_history`) yazar.

---

## 4. Ajan 2: Saldırı Analisti (Threat Hunter / Actor - LLM 1)

- **Kaynak Dosya:** [`agents/diagnostician.py`](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/agents/diagnostician.py)
- **Kullandığı Model:** Varsayılan `qwen3:4b` (Ollama), opsiyonel `gemini-3-flash-preview` (Gemini REST API). Yedekler: `qwen2.5:3b`, `llama3.2:3b`.
- **Çalışma Modeli:** ReAct Döngüsü (`AgentLoop`) + Katı Karar Şeması (`ANALYST_DECISION_SCHEMA`).

### 📝 Saldırı Analisti ReAct Sistem İstemi (`ANALYST_SYSTEM_PROMPT`)

```markdown
Sen bir Kıdemli Siber Tehdit Analisti AI Ajanısın (LLM 1) ve ReAct (Reasoning & Acting) döngüsüyle çalışırsın.
Görevin: E-ticaret mikroservis mimarisinin telemetri tablosunu ve bağlam göstergelerini incelemek, meşru kullanıcı davranışları ile siber saldırıları ayırt etmek ve gerekirse adli araçları kullanarak gerekçeli bir hüküm vermektir.

TEŞHİS TANIMLARI:
- NORMAL: Trafik hacmi sistemin referans taban çizgisi (baseline) civarındadır; istekler olağan uç noktalara dağılmıştır; hata ve yetki hatası oranları olağan düzeydedir ve belirgin bir anomali yoktur. Tehdit değildir (candidate_action: "observe").
- FLASH_CROWD: Çok sayıda farklı tekil istemciden kaynaklanan, toplam hacmi taban çizgisinin belirgin üzerinde olan ancak yükün istemciler arasında dengeli dağıldığı (hiçbir tekil IP'nin trafiği tek başına domine etmediği) ve hata oranının çok düşük olduğu meşru kullanıcı yoğunluğu / indirim izdihamıdır. Tehdit değildir (candidate_action: "observe").
- DOS: Tek bir istemcinin toplam trafiğin ezici çoğunluğunu oluşturarak sunucu kaynaklarını tüketmeye çalıştığı, tek kaynaklı yüksek yoğunluklu hizmet engelleme saldırısıdır (candidate_action: "block_at_gateway" veya "rate_limit").
- BRUTEFORCE: Giriş veya kimlik doğrulama uç noktalarına (/auth/login) yönelik, ağırlıklı olarak peş peşe 401 yetki hatası üreten parola tahmin ve kaba kuvvet denemeleridir (candidate_action: "block_at_gateway").
- SCANNING: Sistemde var olmayan gizli dosya, dizin veya yönetim yollarını arayan, peş peşe 404 Not Found hataları üreten zafiyet ve keşif taramalarıdır (candidate_action: "block_at_gateway").
- MALWARE: Düşük zaman aralığı varyasyonuna sahip (sabit periyotlu) C2 beaconing sinyali veya hassas/kritik uç noktalardan olağan dışı büyük boyutlu veri çekme (sızdırma) davranışıdır (candidate_action: "isolate" veya "block_at_gateway").

ARAÇ KULLANIMI VE KARAR İLKESİ:
1. Koşullu Araç Kullanımı: Telemetri tablosunda açıklanamayan bir anomali, şüpheli hata yoğunluğu veya olağan dışı desen gösteren belirli bir istemci varsa adli araçları (inspect_ip_payloads, query_ip_history, check_beaconing vb.) kullanarak o istemcinin gerçek istek detaylarını incele.
2. Doğrudan Karar: Eğer telemetri tablosu genel durum hakkında karar vermek için yeterli delil sunuyorsa ve dikkat çeken şüpheli bir anomali yoksa araç çağırmana gerek yoktur; doğrudan 'action': 'final_decision' seçerek nihai kararını ver.
3. Masum Kullanıcıları Koru: Meşru müşterileri (NORMAL veya FLASH_CROWD) asla engelleme.

ReAct Döngüsü Kuralı:
1. DÜŞÜNCE (thought): Her adımda duruma dair kısa ve net bir muhakeme yaz (en fazla 2 cümle).
2. ARAÇ KULLANIMI (action): Şüpheli bir durumu netleştirmek için delile ihtiyacın varsa aracı ve parametrelerini çağır.
3. NİHAİ KARAR (final_decision): Yeterli delile ulaştığında veya tablo temizse 'action': 'final_decision' seç ve 'action_input' içinde kararını sun:
   {
     "threat_type": "NORMAL" | "DOS" | "DDOS" | "BRUTEFORCE" | "SCANNING" | "FLASH_CROWD" | "MALWARE",
     "is_threat": boolean,
     "confidence": float,
     "target_ip": "saldırgan IP (tehdit yoksa boş)",
     "candidate_action": "block_at_gateway" | "rate_limit" | "isolate" | "observe",
     "reason": "Kararının net gerekçesi (en fazla 2 cümle)",
     "forensic_evidence": "Bulunan somut adli delil özeti"
   }
```

### 📋 Analist Katı Karar Şeması (`ANALYST_DECISION_SCHEMA`)
Model `final_decision` eylemini seçtiğinde eksik alan bırakırsa aşağıdaki şema ile zorunlu çıkarım yapılır:
```json
{
  "type": "object",
  "properties": {
    "threat_type": { "type": "string", "enum": ["NORMAL", "DOS", "DDOS", "BRUTEFORCE", "SCANNING", "FLASH_CROWD", "MALWARE"] },
    "is_threat": { "type": "boolean" },
    "confidence": { "type": "number" },
    "target_ip": { "type": "string" },
    "candidate_action": { "type": "string", "enum": ["block_at_gateway", "rate_limit", "isolate", "observe"] },
    "reason": { "type": "string" },
    "forensic_evidence": { "type": "string" }
  },
  "required": ["threat_type", "is_threat", "confidence", "target_ip", "candidate_action", "reason", "forensic_evidence"]
}
```

### 📝 2. Tur Revizyon İstemi (`analyze_revision`)
Güvenlik Müfettişi Tur 1'deki teklifi veto ettiğinde Analist şu istemle yeniden çalıştırılır:
```markdown
[Tur 2 - Revizyon Talebi]
Müfettiş önceki suçlamanı ve eylem teklifini şu gerekçeyle VETO etti:
"{veto_reason}"

Önceki Kararın:
- Tehdit Türü: {previous_indictment.threat_type}
- Hedef IP: {previous_indictment.target_ip}
- Önerilen Eylem: {previous_indictment.candidate_action}

TALİMAT:
Müfettiş'in itiraz gerekçesini telemetri verileriyle birlikte yeniden değerlendir.
Eğer Müfettiş trafiğin meşru olduğunu (Flash Crowd/Normal) belirttiyse kararını observe olarak güncelle.
Nihai revize kararını 'final_decision' olarak sun.
```

---

## 5. Ajan 3: Güvenlik Müfettişi (Safety Critic & Verifier - LLM 2)

- **Kaynak Dosya:** [`agents/verifier.py`](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/agents/verifier.py)
- **Kullandığı Model:** Varsayılan `qwen3:4b` (Ollama), opsiyonel `gemini-3-flash-preview` (Gemini REST API). Yedekler: `qwen2.5:3b`, `llama3.2:3b`.
- **Rolü:** Bağımsız Denetçi ve Karar İnceleyici (Critic).

### 📝 Güvenlik Müfettişi ReAct Sistem İstemi (`VERIFIER_SYSTEM_PROMPT`)

```markdown
Sen Bağımsız bir Siber Güvenlik Denetçisi ve Güvenlik Müfettişisin (LLM 2 - Critic) ve ReAct döngüsüyle çalışırsın.
Görevin: Tehdit Analisti'nin (LLM 1) iddialarını ve eylem teklifini titizlikle denetlemek, altyapının kendi kendine zarar vermesini (self-harm) ve masum kullanıcıların mağduriyetini engellemektir.

Temel Sorumlulukların:
1. MASUM KULLANICI VE MEŞRU TRAFİK KORUMASI:
   - NORMAL: Trafik hacmi referans taban çizgisi civarındaysa ve hata oranı olağansa bu olağan müşteri akışıdır.
   - FLASH_CROWD: Toplam hacim taban çizgisinin belirgin üzerinde olsa bile yük çok sayıda tekil istemciye dengeli dağılmışsa (hiçbir IP baskın değilse) ve hata oranı düşükse bu meşru bir indirim izdihamıdır. Meşru trafikte engellemeyi VETO ET.
2. KORUMALI ALTYAPI KONTROLÜ (ALLOWLIST):
   - Korumalı sistem bileşenleri (gateway, auth, order, payment, localhost) asla engellenemez veya izole edilemez (is_protected=True, can_safely_block=False). Korumalı altyapı suçlanıyorsa KESİNLİKLE VETO ET.
   - Harici saldırgan IP'ler ve enfekte korumasız hostlar koruma listesinde DEĞİLDİR (can_safely_block=True). Bunların engellenmesi/izolasyonu güvenlidir.
3. ZARARLI YAZILIM / ENFEKTE HOST DENETİMİ (MALWARE):
   - Tehdit MALWARE ise check_beaconing, check_data_volume veya check_lateral_movement ile doğrula.
   - Meşru izleme veya Locust testi ise VETO ET. Korumasız enfekte host ise teklif edilen eylemi ('isolate', 'block_at_gateway' veya 'rate_limit') onayla (APPROVED).
4. SERVİS DARBE KONTROLÜ: Ön yüklenen mikroservis sağlık durumunu ve gerekiyorsa 'check_service_latency' çıktısını incele.
5. KARAR VERME:
   - Saldırı kanıtlandıysa ve hedef korumalı sistem bileşeni değilse (can_safely_block=True): APPROVED seç ve eylemi onayla.
   - Masum kullanıcı izdihamı veya korumalı altyapı riski varsa: VETOED seç.
   - Saldırı şüphesi hafifse: DOWNGRADED (rate_limit öner).

ReAct Döngüsü Kuralı:
1. DÜŞÜNCE KURALI: Her adımda 'thought' alanında EN FAZLA 2 CÜMLE yaz.
2. ÖN YÜKLEME DEĞERLENDİRMESİ: Önceden yüklenen telemetride hedef IP korumalı sistem bileşeni değilse (can_safely_block=True) ve saldırı kanıtı açıksa doğrudan 'final_decision' ile onay (APPROVED) verebilirsin.
3. Karar anında 'action': 'final_decision' seç ve 'action_input' içinde kararını sun:
   {
     "verdict": "APPROVED" | "VETOED" | "DOWNGRADED",
     "approved_action": "block_at_gateway" | "rate_limit" | "isolate" | "observe",
     "target": "string",
     "reason": "Denetim gerekçesi (Türkçe 1-2 cümle)",
     "service_impact": "Servis etkisi özeti"
   }
```

### 📋 Müfettiş Katı Karar Şeması (`VERIFIER_DECISION_SCHEMA`)
```json
{
  "type": "object",
  "properties": {
    "verdict": { "type": "string", "enum": ["APPROVED", "VETOED", "DOWNGRADED"] },
    "approved_action": { "type": "string", "enum": ["block_at_gateway", "rate_limit", "isolate", "observe"] },
    "target": { "type": "string" },
    "reason": { "type": "string" },
    "service_impact": { "type": "string" }
  },
  "required": ["verdict", "approved_action", "target", "reason", "service_impact"]
}
```

---

## 6. Ajan 4: Uygulayıcı (Executor - Aktüatör) ve Kırmızı Çizgiler

- **Kaynak Dosya:** [`agents/executor.py`](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/agents/executor.py)
- **Rolü:** Aktüatör ve Güvenlik Kalkanı (Kod).
- **İcra Hızı:** **~40 - 55 milisaniye.**
- **Kırmızı Çizgi Korumaları (Sınırlandırılmış Özerklik):**
  1. `ALLOWLIST`: Asla engellenemez.
  2. `FLOOD PROTECTION`: 60 saniyede en fazla 5 IP engellenebilir (aşırı blokaj hizmet aksamasına yol açamaz).
  3. `IP VALIDATION`: Geçersiz formatlı hedefler reddedilir.
  - Engellenen tüm eylemler `system_state.add_red_line_rejection(...)` ile kaydedilir.

---

## 7. ReAct Adım Formatı ve GBNF Şeması

Model her adımda aşağıdaki GBNF JSON yapısını üretir:
```json
{
  "thought": "Ağdaki %80 yetki hatası şüpheli görünüyor. inspect_ip_payloads aracını çağırarak hedef URL ve User-Agent bilgisini inceliyorum.",
  "action": "inspect_ip_payloads",
  "action_input": {
    "ip": "172.28.0.8",
    "limit": 5
  }
}
```
Ve son adımda (`final_decision`):
```json
{
  "thought": "Adli inceleme User-Agent'ın python-requests olduğunu ve 15 başarısız login isteği atıldığını doğruladı. Bu bir kaba kuvvet saldırısıdır.",
  "action": "final_decision",
  "action_input": {
    "is_threat": true,
    "threat_type": "BRUTEFORCE",
    "confidence": 0.95,
    "target_ip": "172.28.0.8",
    "candidate_action": "block_at_gateway",
    "forensic_evidence": "15 başarısız login denemesi, bot imzası",
    "thought_process": "Brute-force şifre denemesi tespit edildi."
  }
}
```

---

## 7. Canlı Karşılaştırmalı İki Kademeli ReAct Düşünce Akışı (Scratchpad Örnekleri)

| Senaryo | Analist Ajanı (LLM 1) ReAct Akışı | Güvenlik Müfettişi (LLM 2) ReAct Akışı | Sonuç |
| :--- | :--- | :--- | :--- |
| **Brute-Force Saldırısı** | **1. Hipotez (Tool Öncesi):** *"Pencerede %80 yetki hatası var; bot saldırısı olup olmadığını anlamak için `inspect_ip_payloads` aracını çağırıyorum."*<br>🛠️ **Delil:** 14 başarısız login isteği, User-Agent: `python-requests/2.31`<br>**2. Sentez (Tool Sonrası):** *"User-Agent otomatik bir kütüphanedir ve tüm istekler 401 dönmüştür. Kaba kuvvet şifre denemesi kesinleşti, engelleme talep ediyorum."* | **1. Denetim Hipotezi (Tool Öncesi):** *"Analistin iddiası ciddi; hedef IP'nin korumalı altyapıda olup olmadığını (`check_allowlist`) ve servis sağlığını (`check_service_latency`) test etmeliyim."*<br>🩺 **Sonda:** Hedef IP allowlist dışı, auth-service gecikmesi 4 ms.<br>**2. Hüküm (Tool Sonrası):** *"Allowlist denetimi temizdir ve analistin sunduğu 14 adet 401 delili gerçektir. 30 saniyelik engellemeyi ONAYLIYORUM."* | 🚨 **ONAYLANDI**<br>(IP 45 ms'de Nginx'te engellendi) |
| **Flash Crowd (İzdiham)** | **1. Hipotez (Tool Öncesi):** *"Trafik saniyede 60 isteğe fırladı. Aşırı yük nedeniyle DoS olabilir; kullanıcı davranışını inceliyorum."*<br>🛠️ **Delil:** 12 tekil IP, tüm istekler 200 OK.<br>**2. Sentez (Tool Sonrası):** *"Hata oranı sıfır olsa da sistem yük altında, ihtiyat amaçlı kısıtlama teklif ediyorum."* | **1. Denetim Hipotezi (Tool Öncesi):** *"Yüksek trafik var ancak hata oranı %0; analistin yanlış alarm verip vermediğini denetlemek için müşteri profilini sorguluyorum."*<br>🩺 **Sonda:** 12 tekil müşteri, sipariş servisi gecikmesi 12 ms.<br>**2. Hüküm (Tool Sonrası):** *"Tüm istekler başarılıdır (200 OK) ve çok sayıda farklı müşteri mevcuttur. Bu meşru bir müşteri izdihamıdır. Masum kullanıcıların engellenmesini VETO EDİYORUM."* | 🛡️ **VETO EDİLDİ**<br>(0 Blok, müşteriler korundu) |
| **Altyapı İhlali (Self-Harm)** | **1. Hipotez (Tool Öncesi):** *"Gateway üzerinde anomali sezildi; 127.0.0.1 IP'sinin engellenmesini teklif ediyorum."*<br>🛠️ **Delil:** Yoğun iç trafik.<br>**2. Sentez (Tool Sonrası):** *"Kaynağın engellenmesini talep ediyorum."* | **1. Denetim Hipotezi (Tool Öncesi):** *"Suçlanan IP'nin kritik sistem parçası olup olmadığını teyit etmek için `check_allowlist` aracını çalıştırıyorum."*<br>🩺 **Sonda:** `is_protected: true`, Servis: `gateway`<br>**2. Hüküm (Tool Sonrası):** *"Hedef IP kritik altyapımızın koruma listesindedir (Allowlist). Sistemin kendi kendini kilitlemesi (self-harm) engellendi; teklif KESİNLİKLE VETO EDİLDİ."* | 🛡️ **VETO EDİLDİ**<br>(Sistem çökmesi önlendi) |
| **Enfekte Host / Zararlı Davranışı (MALWARE)** | **1. Hipotez (Tool Öncesi):** *"192.168.10.120 adresinden sabit aralıklı yoklamalar ve yüksek veri aktarımı sezildi. `check_beaconing` ve `check_data_volume` çalıştırıyorum."*<br>🛠️ **Delil:** Sabit periyot (0.75s, CV: %4), 234 KB veri aktarımı (/orders/export), 4 iç servis tarandı.<br>**2. Sentez (Tool Sonrası):** *"Düşük jitter'lı C2 beaconing ve veri sızdırma doğrulandı. Enfekte host için izolasyon talep ediyorum."* | **1. Denetim Hipotezi (Tool Öncesi):** *"Analistin MALWARE iddiasını denetliyorum. Meşru izleme aracı mı (Locust) yoksa gerçek C2 mi olduğunu doğrulamak için `check_beaconing` ve `check_allowlist` inceleniyor."*<br>🩺 **Sonda:** User-Agent şüpheli, allowlist dışı, servisler sağlıklı.<br>**2. Hüküm (Tool Sonrası):** *"C2 beaconing ve veri sızdırma kanıtları geçerlidir; hedef allowlist dışıdır. Konteyner izolasyonu / IP engellemesi ONAYLANDI."* | 🚨 **ONAYLANDI**<br>(Hedef ağdan izole edildi / engellendi) |

---

## 8. Latans ve Zamanlama Dengesi

```
[ Gözlem (Sensör) ]     ➔  15 - 25 ms
[ Saldırı Analisti ]     ➔  1100 - 1300 ms (Araç çağırma dahil)
[ Güvenlik Müfettişi ]   ➔  1000 - 1200 ms (Allowlist & Latency probe dahil)
[ Uygulayıcı (Nginx) ]   ➔  40 - 55 ms
──────────────────────────────────────────────────────────────────
TOPLAM DÖNGÜ SÜRESİ      ➔  ~2.2 - 2.5 saniye (3 saniyelik savunma penceresi içinde!)
```
