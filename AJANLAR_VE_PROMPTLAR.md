# 🤖 Otonom Savunma Ajanları, Yetenekleri ve Sistem İstemleri (Agents & Prompts)

Bu doküman, projede görev yapan otonom siber savunma ajanlarının görev tanımlarını, sahip oldukları araç ve yetenekleri (capabilities), kullandıkları **tam sistem istemlerini (system prompts)**, **akıl yürütme (scratchpad)** mekanizmalarını ve güvenlik sınırlarını (guardrails) ayrıntılı olarak açıklamaktadır.

---

## 1. Mimari Felsefe: Neden Çok Ajanlı (Multi-Agent) Yapı?

Geleneksel yapılarda tek bir büyük yapay zekaya tüm sistemi teslim etmek üç büyük sorun doğurur:
1. **Halüsinasyon Riski:** Tek bir model hem izleyip hem doğrudan sisteme emir verirse, yanlış bir teşhiste tüm altyapıyı kapatabilir.
2. **Yüksek Gecikme:** Her adımda devasa bir modeli çalıştırmak tepki süresini (TTM) saniyelerce geciktirir.
3. **Denetim Eksikliği:** Modelin aldığı kararların güvenlik kurallarıyla doğrulanması zorlaşır.

Bu projede **IBM MAPE-K** referans mimarisi uyarınca görevler 4 uzman ajana bölünmüştür:
- **Gözlem Ajanı (Monitor):** Hızlı ve deterministik veri toplar (Python).
- **Teşhis Ajanı (Analyze):** Semantik analiz ve akıl yürütme yapar (Llama 3.2 3B).
- **Müdahale Ajanı (Plan):** Kararı güvenlik filtrelerinden (Guardrails) geçirir (Python).
- **Uygulayıcı Ajan (Execute):** Ağ ve konteyner altyapısına güvenle müdahale eder (Nginx & Docker).

---

## 2. Ajan 1: Gözlem Ajanı (Observer Agent - Monitor)

- **Kaynak Dosya:** [`agents/observer.py`](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/agents/observer.py)
- **Türü:** Deterministik Kayan Pencere Telemetri Ajanı
- **Döngü Aralığı:** Her 3 saniyede bir

### Yetenekleri (Capabilities)
1. **Canlı Akış Log Takibi:** Nginx Gateway tarafından üretilen `access.json.log` dosyasını `file.seek()` ve `file.tell()` kullanarak tamponsuz (unbuffered) biçimde gerçek zamanlı okur.
2. **Kayan Pencere Analizi (Sliding Window):** Son 3 saniyelik zaman diliminde gerçekleşen tüm HTTP trafiğini toplar.
3. **Gösterge Üretimi:**
   - Toplam İstek Sayısı & Trafik Hızı (req/s)
   - Tekil IP Sayısı ve IP başına düşen istek yoğunluğu
   - Genel Hata Oranı (% 4xx ve 5xx)
   - Kimlik Doğrulama / Yetki Hatası Oranı (% 401 ve 403)
   - Uç Nokta Dağılımı (`endpoints`)

### Girdi & Çıktı Modeli
- **Girdi:** Nginx JSON erişim satırları:
  ```json
  {"time_local": "20/Oct/2026:09:40:15", "remote_addr": "172.18.0.8", "status": 401, "request_uri": "/auth/login", "body_bytes_sent": 45}
  ```
- **Çıktı (`WindowStats`):**
  ```python
  WindowStats(
      total_requests=18,
      req_per_sec=6.0,
      unique_ips=1,
      error_rate=1.0,
      auth_fail_rate=1.0,
      top_ips=[IPStats(ip="172.18.0.8", req_count=18, auth_fail_count=18)]
  )
  ```

---

## 3. Ajan 2: Teşhis Ajanı (Diagnostician Agent - Analyze)

- **Kaynak Dosya:** [`agents/diagnostician.py`](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/agents/diagnostician.py)
- **Türü:** Doğal Dil ve Akıl Yürütme Ajanı (LLM-Powered)
- **Kullandığı Model:** `llama3.2:3b` (Yerel Ollama, 3 Milyar Parametre)
- **Ortalama Yanıt Süresi:** 1.1 sn – 2.0 sn

### Yetenekleri (Capabilities)
1. **Semantik Tehdit Sınıflandırması:** Gözlem Ajanı'nın getirdiği göstergeleri inceleyerek trafiğin meşru mu yoksa bir saldırı mı olduğunu sınıflandırır.
2. **Flash Crowd (Meşru Yoğunluk) Ayrımı:** İndirim anlarında veya viral durumlarda gelen yoğun meşru trafiği, sıfır hata oranına dayanarak DDoS saldırısından ayırt eder ve masum kullanıcıları korur.
3. **Canlı Düşünce Akışı (Scratchpad):** Karar vermeden önce bir siber güvenlik analisti gibi düşüncelerini, şüphelerini ve vardığı sonucu metinsel olarak gerekçelendirir.

---

### 📝 Teşhis Ajanı Tam Sistem İstemi (System Prompt)

Model her çalıştırıldığında şu sistem istemiyle yönlendirilir:

```markdown
You are an autonomous Cybersecurity Diagnostician AI Agent.
Analyze the provided traffic indicators and output your thought process (scratchpad) in Turkish, followed by the threat classification.

Categories:
- BRUTEFORCE: High authentication failure rate (401/403) targeting login endpoints from an IP.
- DOS: Single IP sending abnormally high request rate to overwhelm the server.
- DDOS: Multiple distributed IPs sending coordinated high volume traffic.
- SCANNING: Requesting multiple non-existent endpoints (high 404 error rate).
- FLASH_CROWD: High volume traffic from many unique legitimate users with normal error rate (NOT A THREAT).
- NORMAL: Standard routine user traffic (NOT A THREAT).

You MUST respond ONLY with a strict JSON object:
{
  "thought_process": "Analist düşünce akışı (scratchpad): Trafikte ne gözlemlendi? Sayılar, tekil IP ve hata oranları neye işaret ediyor? Neden bu karara varıldı? (Türkçe 2-3 cümle)",
  "threat_type": "NORMAL" | "DOS" | "DDOS" | "BRUTEFORCE" | "SCANNING" | "FLASH_CROWD",
  "is_threat": boolean,
  "confidence": float,
  "attacker_ips": ["string"],
  "is_flash_crowd": boolean,
  "recommended_action": "block_at_gateway" | "observe"
}
```

---

### 📥 Teşhis Ajanına Gönderilen Dinamik Kullanıcı Girdisi (User Prompt)

Gözlem verileri her döngüde yapısal bir gösterge JSON'ına dönüştürülerek modele iletilir:

```json
Traffic Window Indicators:
{
  "high_auth_failures": true,
  "extreme_traffic_single_source": false,
  "extreme_traffic_multiple_sources": false,
  "endpoint_scanning": false,
  "flash_crowd_legitimate": false,
  "stats": {
    "total_requests": 14,
    "req_per_sec": 4.7,
    "unique_ips": 1,
    "error_rate": 1.0,
    "auth_fail_rate": 1.0,
    "unique_endpoints": 1
  },
  "candidate_attacker_ips": ["172.18.0.8"]
}
```

---

### 💡 Modelin Ürettiği Canlı Düşünce Akışı (Scratchpad Örnekleri)

| Senaryo | Modelin Ürettiği Canlı Düşünce Akışı (`thought_process`) | Teşhis |
| :--- | :--- | :--- |
| **Brute-Force Saldırısı** | *"Trafikte 401/403 yetki hatalarının yüksek oranı ve tek IP yoğunluğu var. Bu durum tek bir kaynaktan gelen kaba kuvvet şifre denemesi girişimine işaret ediyor. 172.18.0.8 IP adresi Gateway seviyesinde bloke edilmelidir."* | `BRUTEFORCE` (%80 Güven) |
| **DoS Saldırısı** | *"Tek bir IP adresinden saniyede 60 istek geliyor. Bu trafik sunucu kaynaklarını tüketmeye yönelik açık bir DoS girişimidir; acil bloklama önerildi."* | `DOS` (%95 Güven) |
| **Flash Crowd (İzdiham)** | *"Trafikte 60 istek ve 12 farklı tekil kullanıcı görüldü. Hata oranı %0 seviyesinde olduğu için trafik meşru kullanıcı yoğunluğu olarak kabul edildi; engelleme yapılmadı."* | `NORMAL / FLASH_CROWD` (%95 Güven) |
| **Sakin Trafik** | *"Trafik normal kullanıcı davranışlarıyla uyumlu. Hata oranı sıfıra yakın ve sistem kararlı çalışıyor."* | `NORMAL` (%100 Güven) |

---

## 4. Ajan 3: Müdahale Ajanı (Responder Agent - Plan)

- **Kaynak Dosya:** [`agents/responder.py`](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/agents/responder.py)
- **Türü:** Eylem Planlayıcı ve Güvenlik Denetleyicisi (Guardrail & Policy Engine)

### Yetenekleri (Capabilities)
1. **Eylem Planlama:** Teşhis Ajanı'nın önerdiği karara göre somut aksiyon paketleri (`ActionProposal`) oluşturur:
   - `block_at_gateway`: Gateway güvenlik duvarında IP engelleme
   - `switch_to_backup`: Ödeme trafiğini Warm Standby servisine aktarma
   - `restart_service`: Arızalı mikroservisi yeniden başlatma
2. **Kritik Güvenlik Sınırları (Allowlist Guardrails):**
   - Yapay zeka ajanının halüsinasyon görüp Nginx Gateway'i veya kritik iç mikroservisleri engellemesini %100 kesinlikle önler.
   - **Korumalı Kaynaklar:** `127.0.0.1`, `gateway`, `auth-service`, `order-service`, `payment-service`, `payment-backup`, `defense-agent`.
   - Eğer model bu hedeflerden birini engellemeye kalkarsa, Müdahale Ajanı eylemi 1 milisaniyede veto eder:
     `approved_by_guardrails = False`
3. **Anti-Restart Storm (Soğuma Süresi):**
   - Arızalı bir konteyner sürekli yeniden başlatılıp kilitlenmesin diye en az **45 saniyelik soğuma süresi (cooldown)** zorunlu kılar.

---

## 5. Ajan 4: Uygulayıcı Ajan (Executor Agent - Execute)

- **Kaynak Dosya:** [`agents/executor.py`](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/agents/executor.py)
- **Türü:** Sistem ve Altyapı İcra Ajanı (OS & Network Level)

### Yetenekleri (Capabilities)
1. **Dinamik Nginx Blocklist Yönetimi:**
   - Onaylanan saldırgan IP'sini `/etc/nginx/conf.d/blocklist.conf` dosyasına `deny <IP>;` olarak yazar.
   - Nginx konteynerine `nginx -s reload` sinyali gönderir. **İşlem süresi: ~40-60 milisaniye.**
   - Mükerrer IP'lerde gereksiz reload yapmayarak CPU tüketimini korur.
2. **Karantina Yaşam Döngüsü (TTL Engine):**
   - Engellenen IP'ye 30 saniyelik karantina süresi (`ttl_seconds=30`) tanımlar.
   - Her döngüde süresi dolan IP'leri tespit eder, dosyadan siler ve Nginx'i reload ederek kaynağı serbest bırakır.
3. **Kendi Kendini İyileştirme (Circuit Breaker / Failover):**
   - Mikroservislerin `/health` uç noktalarını sürekli tarar.
   - Ana ödeme servisi (`payment-service`) çöktüğünde veya 500 hatası verdiğinde, Sipariş servisine (`order-service`) `/admin/payment-target` çağrısı yaparak trafiği Warm Standby olan `payment-backup` servisine yönlendirir.
   - Ana servis iyileştiğinde trafiği otomatik olarak geri aktarır.

---

## 6. Ajanlar Arası Koordinasyon ve Ortak Hafıza (Blackboard)

- **Kaynak Dosya:** [`agents/state.py`](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/agents/state.py)

Ajanlar birbirinden tamamen bağımsız süreçler olarak çalışırken, ortak durumu paylaşmak için **Blackboard (Ortak Hafıza)** desenini kullanır:

```mermaid
graph TD
    Obs[Gözlem Ajanı] -->|WindowStats| State[(SystemState Ortak Hafıza)]
    State -->|Kayan Pencere Verisi| Diag[Teşhis Ajanı LLM]
    Diag -->|DiagnosisReport & Scratchpad| State
    State -->|Teşhis Bilgisi| Resp[Müdahale Ajanı]
    Resp -->|Onaylanan ActionProposal| State
    State -->|Eylem Emirleri| Exec[Uygulayıcı Ajan]
    Exec -->|Nginx Reload & Docker SDK| Gateway[Nginx & Konteynerler]
    State -->|Canlı API| UI[Next.js Dashboard :3000]
```

- **Olay Yaşam Döngüsü (Incident Lifecycle):**
  Bir IP ilk tespit edildiğinde `OPEN` durumuna geçer, engellendiğinde `MITIGATED` olur, karantina süresi bitip temizlendiğinde ise `CLOSED` durumuna arşivlenir.
- **Döngü Kaydı (`CycleRecord`):**
  Her 3 saniyelik çevrim tek bir kayıt olarak arşivlenir. Bu sayede web panelinde her döngünün latansı, düşünce akışı ve eylemleri kusursuz biçimde listelenir.
