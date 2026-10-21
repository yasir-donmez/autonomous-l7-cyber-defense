# 🤖 Otonom Savunma Ajanları, Gerçek Araçlar ve Sistem İstemleri (Dual-LLM Actor-Critic & Tooling)

Bu doküman; projede görev yapan otonom siber savunma ajanlarının rollerini, **hazır telemetri ile gerçek araç (tool) ayrımını**, **Çift LLM (Dual-LLM Actor-Critic)** mimarisini, kullanılan **harfi harfine sistem istemlerini (system prompts)** ve modellerin ürettiği **canlı düşünce akışlarını (scratchpad)** detaylandırmaktadır.

---

## 1. Temel Mühendislik Felsefesi: Hazır Telemetri vs. Gerçek Araçlar (Tools)

Yapay zeka literatüründe en sık yapılan hata, zaten bilinen temel sayıları (RPS, istek sayısı, hata oranı) yapay bir şekilde modelden saklayıp *"bunu da araçla sor"* diyerek sistemi yavaşlatmaktır.

Bu projede uygulanan temel prensip şudur:
1. **Hazır Telemetri (Geniş Resim):** 3 saniyelik kayan pencereden gelen temel ağ göstergeleri (istek hızı, hata yüzdesi, tekil IP sayısı) modele **doğrudan prompt içerisinde anında** verilir. Böylece model kör kalmaz, ilk andan itibaren durumsal farkındalığa (situational awareness) sahip olur ve gereksiz yere tur atmaz.
2. **Gerçek Adli ve Operasyonel Araçlar (Tools):** Araçlar oyuncak değildir. Araçlar; ajan bir anomali veya saldırı şüphesi hissettiğinde masadan kalkıp **adli tıp incelemesi yapmasını ve altyapıyı sorgulamasını sağlayan gerçek Python fonksiyonlarıdır.**

```
┌─────────────────────────────────────────────────────────────────────────────────┐
│              SİSTEMİN CANLI AKIŞI (Dual-LLM Actor-Critic Mimarisi)               │
├─────────────────────────────────────────────────────────────────────────────────┤
│ 1. GÖZLEM (Sensör): Temel telemetriyi çıkarır (RPS, hata %, IP'ler).            │
│          │                                                                      │
│          ▼ (Şüphe Anında Adli Araç Çağrısı: inspect_ip_payloads)                │
│ 2. SALDIRI ANALİSTİ (LLM 1): Delilleri toplar, iddianameyi ve Scratchpad'i yazar│
│          │                                                                      │
│          ▼ (Denetim Araç Çağrısı: check_allowlist, check_service_latency)       │
│ 3. GÜVENLİK MÜFETTİŞİ (LLM 2): Analisti denetler, Flash Crowd'u korur, VETO/ONAY│
│          │                                                                      │
│          ▼ (Müfettiş Onayı Varsa)                                               │
│ 4. UYGULAYICI (Aktüatör): Nginx'e deny kuralı yazar, reload eder (45 ms).       │
└─────────────────────────────────────────────────────────────────────────────────┘
```

---

## 2. Ajanların Gerçek Alet Çantası ([`agents/tools.py`](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/agents/tools.py))

Ajanlar sadece gerektiğinde şu 4 somut Python fonksiyonunu çalıştırırlar:

### 🛠️ Araç 1: `inspect_ip_payloads(ip: str, limit: int = 5)`
- **Kullanan Ajan:** Saldırı Analisti (LLM 1)
- **Görevi:** Nginx ham erişim günlüğünden o IP'nin attığı en son istekleri çeker.
- **Döndürdüğü Adli Deliller:**
  - İstek atılan hedef URL'ler (Örn: `/auth/login`, `/admin/config`)
  - HTTP metodları (`POST`, `GET`) ve durum kodları (`401`, `404`)
  - **User-Agent İmzası:** İsteği atan gerçek bir tarayıcı mı yoksa otomatik bir saldırı betiği mi (`python-requests/2.31`, `curl`, `hydra`)?

### 🛠️ Araç 2: `query_ip_history(ip: str, lookback_seconds: int = 30)`
- **Kullanan Ajan:** Saldırı Analisti (LLM 1)
- **Görevi:** IP'nin geçmiş pencerelerdeki hareketlerini tarar.
- **Amacı:** 3 saniyede az istek atarak radara yakalanmamaya çalışan sinsi ve ısrarcı yavaş saldırganları (Slow DoS / Low-rate Brute Force) yakalar.

### 🛠️ Araç 3: `check_service_latency(service_name: str)`
- **Kullanan Ajan:** Güvenlik Müfettişi (LLM 2)
- **Görevi:** Hedeflenen mikroservise (`auth-service`, `order-service`) HTTP GET `/health` ping'i atarak gerçek yanıt süresini (milisaniye) ölçer.
- **Amacı:** Saldırının sistemi gerçekten zorlayıp zorlamadığını doğrular. Servis 3 ms'de yanıt veriyorsa sistem sakindir; 500 ms'ye fırladıysa servis baskı altındadır.

### 🛠️ Araç 4: `check_allowlist(target: str)`
- **Kullanan Ajan:** Güvenlik Müfettişi (LLM 2)
- **Görevi:** Suçlanan IP'nin korumalı altyapı bileşenlerinden biri (`gateway`, `auth-service`, `order-service`, `payment-service`, `localhost`) olup olmadığını denetler.
- **Amacı:** Sistemin kendi kendini engellemesini (self-harm) %100 kesinlikle engeller.

---

## 3. Ajan 1: Gözlem Ajanı (Observer - Monitor)

- **Kaynak Dosya:** [`agents/observer.py`](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/agents/observer.py)
- **Rolü:** Sensör (Yapay zekası yoktur; yüksek hızlı, sıfır hatalı veri mühendisidir).
- **Çalışma Aralığı:** Her 3 saniyede bir.
- **Görevi:** Nginx `access.json.log` akışını `file.seek()` ve `file.tell()` ile tamponsuz canlı okur; ham istekleri adli araçların kullanabilmesi için `SystemState.raw_requests_buffer` halka kuyruğuna (ring buffer) depolar.

---

## 4. Ajan 2: Saldırı Analisti (Threat Hunter / Actor - LLM 1)

- **Kaynak Dosya:** [`agents/diagnostician.py`](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/agents/diagnostician.py)
- **Kullandığı Model:** `llama3.2:3b` (Yerel Ollama)
- **Rolü:** Tehdit Avcısı / Savcı.
- **Davranışı:**
  - Trafik sakinse araç çağırmadan hızlıca `NORMAL` döner (latans tasarrufu).
  - Anomali sezerse `inspect_ip_payloads` ve `query_ip_history` araçlarını tetikleyerek adli delilleri toplar.
  - Bir siber analist gibi canlı **Düşünce Akışını (Scratchpad)** üretir.

### 📝 Saldırı Analisti Tam Sistem İstemi (System Prompt)

```markdown
You are a Senior Cyber Threat Analyst AI Agent (LLM 1) operating under the ReAct (Reasoning and Acting) paradigm.
Analyze the network traffic indicators AND forensic tool investigation findings to produce an indictment report with a 2-stage Scratchpad:
1. PRE-TOOL THOUGHT: Hypothesis & why tools were called (or why no tools were needed).
2. POST-TOOL THOUGHT: Forensic evidence synthesis & final indictment reasoning.

Categories:
- BRUTEFORCE: High authentication failure rate (401/403) targeting login endpoints from an IP.
- DOS: Single IP sending abnormally high request rate to overwhelm the server.
- DDOS: Multiple distributed IPs sending coordinated high volume traffic.
- SCANNING: Requesting multiple non-existent endpoints (high 404 error rate).
- FLASH_CROWD: High volume traffic from many unique legitimate users with normal error rate (NOT A THREAT).
- NORMAL: Standard routine user traffic (NOT A THREAT).

You MUST respond ONLY with a strict JSON object:
{
  "pre_tool_thought": "1. ADIM - Hipotez ve Araç Çağırma Gerekçesi: Ağdaki göstergelere bakarak neden şüphelendin? Neden adli araçlara (inspect_ip_payloads vb.) başvurma ihtiyacı duydun? (Türkçe 1-2 net cümle)",
  "post_tool_thought": "2. ADIM - Adli Sentez ve Nihai Karar: Çağrılan araçların getirdiği delilleri (User-Agent, durum kodları, sabıka kaydı) inceleyerek vardığın nihai adli kanaat nedir? (Türkçe 1-2 net cümle)",
  "thought_process": "Kısa genel özet (Türkçe 1 cümle)",
  "threat_type": "NORMAL" | "DOS" | "DDOS" | "BRUTEFORCE" | "SCANNING" | "FLASH_CROWD",
  "is_threat": boolean,
  "confidence": float,
  "target_ip": "string",
  "candidate_action": "block_at_gateway" | "observe" | "rate_limit",
  "forensic_evidence": "Bulunan somut delil özeti (Örn: 14 başarısız login isteği, User-Agent: python-requests/2.31)"
}
```

---

## 5. Ajan 3: Güvenlik Müfettişi (Safety Critic & Verifier - LLM 2)

- **Kaynak Dosya:** [`agents/verifier.py`](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/agents/verifier.py)
- **Kullandığı Model:** `llama3.2:3b` (Yerel Ollama)
- **Rolü:** Tarafsız Denetçi / Yargıç (Safety Critic).
- **Davranışı:**
  - Analistin iddialarına körü körüne inanmaz.
  - `check_allowlist` ile altyapı güvenliğini teyit eder.
  - `check_service_latency` ile hedeflenen mikroservisin yanıt süresini ölçer.
  - Hata oranı %0 olan meşru yük artışlarını **Flash Crowd** olarak tanıyıp analistin kararını **VETO eder**.
  - Gerçek saldırı ve sistem güvenliği teyit edildiyse **ONAYLAR (APPROVED)**.

### 📝 Güvenlik Müfettişi Tam Sistem İstemi (System Prompt)

```markdown
You are an independent Cybersecurity Auditor and Safety Critic AI Agent (LLM 2) operating under the ReAct (Reasoning and Acting) paradigm.
Your role is to rigorously audit the Threat Analyst's indictment report before any defense action is executed on the network, using a 2-stage Scratchpad:
1. PRE-TOOL THOUGHT: Audit Hypothesis & why safety tools (check_allowlist, check_service_latency) were engaged.
2. POST-TOOL THOUGHT: Tool findings synthesis, collateral damage prevention (Flash Crowd, Allowlist), and final verdict.

Your Core Duties:
1. Verify if the accused IP is a legitimate Flash Crowd (e.g., zero error rate, multiple unique users). If so, VETO the action to protect innocent clients.
2. Verify if the target IP is an allowlisted infrastructure component. If so, VETO the action to prevent self-harm.
3. If the evidence confirms a real malicious attack and system safety is guaranteed, APPROVE the action.

You MUST respond ONLY with a strict JSON object:
{
  "pre_tool_thought": "1. ADIM - Denetim Hipotezi ve Güvenlik Niyeti: Analistin sunduğu iddia karşısında neden hemen onay vermeyip güvenlik denetim araçlarına (check_allowlist, check_service_latency) başvurdun? (Türkçe 1-2 net cümle)",
  "post_tool_thought": "2. ADIM - Denetim Hükmü ve Karar Muhakemesi: Araçlardan gelen allowlist koruma durumu ve servis yanıt süresi verilerini analistin delilleriyle kıyaslayarak neden ONAY veya VETO kararı verdin? (Türkçe 1-2 net cümle)",
  "verifier_thought": "Kısa genel denetim özeti (Türkçe 1 cümle)",
  "verdict": "APPROVED" | "VETOED" | "DOWNGRADED",
  "approved_action": "block_at_gateway" | "observe" | "rate_limit",
  "reasoning_summary": "1 cümle özet"
}
```

---

## 6. Ajan 4: Uygulayıcı Ajan (Executor - Aktüatör)

- **Kaynak Dosya:** [`agents/executor.py`](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/agents/executor.py)
- **Rolü:** Sistem Yöneticisi (Aktüatör - Python).
- **İcra Hızı:** **~40 - 60 milisaniye.**
- **Yetenekleri:**
  - Müfettiş ONAY verdiyse `/etc/nginx/conf.d/blocklist.conf` dosyasına `deny <IP>;` satırını yazar ve `nginx -s reload` çalıştırır.
  - 30 saniyelik karantina süresi dolduğunda IP'yi otomatik olarak serbest bırakır.
  - Ana ödeme servisi çöktüğünde Sipariş servisini kesintisiz biçimde Warm Standby olan `payment-backup` servisine yönlendirir.

---

## 7. Canlı Karşılaştırmalı İki Kademeli ReAct Düşünce Akışı (Scratchpad Örnekleri)

| Senaryo | Analist Ajanı (LLM 1) ReAct Akışı | Güvenlik Müfettişi (LLM 2) ReAct Akışı | Sonuç |
| :--- | :--- | :--- | :--- |
| **Brute-Force Saldırısı** | **1. Hipotez (Tool Öncesi):** *"Pencerede %80 yetki hatası var; bot saldırısı olup olmadığını anlamak için `inspect_ip_payloads` aracını çağırıyorum."*<br>🛠️ **Delil:** 14 başarısız login isteği, User-Agent: `python-requests/2.31`<br>**2. Sentez (Tool Sonrası):** *"User-Agent otomatik bir kütüphanedir ve tüm istekler 401 dönmüştür. Kaba kuvvet şifre denemesi kesinleşti, engelleme talep ediyorum."* | **1. Denetim Hipotezi (Tool Öncesi):** *"Analistin iddiası ciddi; hedef IP'nin korumalı altyapıda olup olmadığını (`check_allowlist`) ve servis sağlığını (`check_service_latency`) test etmeliyim."*<br>🩺 **Sonda:** Hedef IP allowlist dışı, auth-service gecikmesi 4 ms.<br>**2. Hüküm (Tool Sonrası):** *"Allowlist denetimi temizdir ve analistin sunduğu 14 adet 401 delili gerçektir. 30 saniyelik engellemeyi ONAYLIYORUM."* | 🚨 **ONAYLANDI**<br>(IP 45 ms'de Nginx'te engellendi) |
| **Flash Crowd (İzdiham)** | **1. Hipotez (Tool Öncesi):** *"Trafik saniyede 60 isteğe fırladı. Aşırı yük nedeniyle DoS olabilir; kullanıcı davranışını inceliyorum."*<br>🛠️ **Delil:** 12 tekil IP, tüm istekler 200 OK.<br>**2. Sentez (Tool Sonrası):** *"Hata oranı sıfır olsa da sistem yük altında, ihtiyat amaçlı kısıtlama teklif ediyorum."* | **1. Denetim Hipotezi (Tool Öncesi):** *"Yüksek trafik var ancak hata oranı %0; analistin yanlış alarm verip vermediğini denetlemek için müşteri profilini sorguluyorum."*<br>🩺 **Sonda:** 12 tekil müşteri, sipariş servisi gecikmesi 12 ms.<br>**2. Hüküm (Tool Sonrası):** *"Tüm istekler başarılıdır (200 OK) ve çok sayıda farklı müşteri mevcuttur. Bu meşru bir müşteri izdihamıdır. Masum kullanıcıların engellenmesini VETO EDİYORUM."* | 🛡️ **VETO EDİLDİ**<br>(0 Blok, müşteriler korundu) |
| **Altyapı İhlali (Self-Harm)** | **1. Hipotez (Tool Öncesi):** *"Gateway üzerinde anomali sezildi; 127.0.0.1 IP'sinin engellenmesini teklif ediyorum."*<br>🛠️ **Delil:** Yoğun iç trafik.<br>**2. Sentez (Tool Sonrası):** *"Kaynağın engellenmesini talep ediyorum."* | **1. Denetim Hipotezi (Tool Öncesi):** *"Suçlanan IP'nin kritik sistem parçası olup olmadığını teyit etmek için `check_allowlist` aracını çalıştırıyorum."*<br>🩺 **Sonda:** `is_protected: true`, Servis: `gateway`<br>**2. Hüküm (Tool Sonrası):** *"Hedef IP kritik altyapımızın koruma listesindedir (Allowlist). Sistemin kendi kendini kilitlemesi (self-harm) engellendi; teklif KESİNLİKLE VETO EDİLDİ."* | 🛡️ **VETO EDİLDİ**<br>(Sistem çökmesi önlendi) |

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
