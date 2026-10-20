# 🏛️ Sistem Mimarisi ve Tasarım Dokümanı (Architecture Document)

Bu doküman, **Çok Ajanlı (MAPE-K) Otonom Siber Savunma ve Kendi Kendini İyileştiren Ağ Mimarisi**'nin teknik altyapısını, bileşenler arası veri akışını ve güvenlik mekanizmalarını detaylandırır.

---

## 1. Genel Mimari Bakış (High-Level Architecture)

Sistem, izole bir Docker ağı (`app-net`) içerisinde 8 bağımsız konteyner ile çalışır. Dış dünya ve istemciler sadece **Nginx Gateway (Port 80)** ile iletişim kurar. Tüm iç mikroservisler dış ağa kapalıdır.

```
                      [ İnternet / İstemciler ]
                                  │
                                  ▼
                     ┌─────────────────────────┐
                     │   Nginx Gateway (:80)   │ ◄─── (Dinamik IP Engelleme)
                     └────────────┬────────────┘
                                  │ JSON Access Logs
                                  ▼
      ┌────────────────────────────────────────────────────────┐
      │       Otonom Savunma Ajanı (FastAPI + LLM :8000)        │
      │                                                        │
      │  [GÖZLEM] ──➔ [TEŞHİS] ──➔ [MÜDAHALE] ──➔ [UYGULAYICI] │
      │  (Nginx Log)  (Llama 3.2)  (Guardrail)   (Nginx Reload)│
      └───────────────────────────┬────────────────────────────┘
                                  │
                 ┌────────────────┴────────────────┐
                 ▼                                 ▼
      ┌─────────────────────┐           ┌─────────────────────┐
      │  auth-service (:8000)│           │ order-service (:8000)│
      └─────────────────────┘           └──────────┬──────────┘
                                                   │
                                      ┌────────────┴────────────┐
                                      ▼ (Aktif)                 ▼ (Standby)
                           ┌─────────────────────┐   ┌─────────────────────┐
                           │ payment-service     │   │ payment-backup      │
                           │ (Ana Ödeme)         │   │ (Yedek Ödeme)       │
                           └─────────────────────┘   └─────────────────────┘
```

---

## 2. IBM MAPE-K Kapalı Döngü Modeli

Sistem, otonom bilişimde (autonomic computing) endüstri standardı olan **IBM MAPE-K** döngüsünü her 3 saniyede bir işletir:

### A. Monitor (Gözlem Ajanı - `agents/observer.py`)
- Nginx'in ürettiği tamponsuz (unbuffered) `access.json.log` dosyasını `file.tell()` / `file.seek()` ile gerçek zamanlı okur.
- 3 saniyelik kayan pencere (sliding window) metriklerini çıkarır:
  - Toplam İstek Sayısı & Saniyelik Hız (`req_per_sec`)
  - Tekil IP Sayısı (`unique_ips`)
  - Genel Hata Oranı (`error_rate`, HTTP 4xx ve 5xx)
  - Yetki Hatası Oranı (`auth_fail_rate`, HTTP 401 ve 403)
  - IP başına istatistikler (`top_ips`) ve hedef uç nokta dağılımı (`endpoints`)

### B. Analyze (Teşhis Ajanı - `agents/diagnostician.py`)
- Yerel Ollama altyapısında koşan **Llama 3.2 (3B)** modeli ile çalışır.
- Sayısal metrikleri doğrudan yorumlamak yerine insan uzman gibi akıl yürütür:
  - **Düşünce Akışı (Scratchpad):** Model karar vermeden önce `thought_process` alanında Türkçe analist muhakemesi üretir.
  - **Sınıflandırma:** `BRUTEFORCE`, `DOS`, `DDOS`, `SCANNING`, `FLASH_CROWD` veya `NORMAL`.
  - **Ayrım Gücü:** Hata oranının sıfır olduğu ani yük artışlarını **FLASH_CROWD (Meşru Yoğunluk)** olarak tanır ve masum kullanıcıların engellenmesini önler.

### C. Plan (Müdahale Ajanı - `agents/responder.py`)
- Teşhis raporunu inceler ve somut eylem teklifleri (`ActionProposal`) üretir.
- **Kritik Güvenlik Sınırı (Allowlist Guardrails):**
  - Gateway, auth-service, order-service, payment servisleri ve localhost **asla engellenemez / izole edilemez**.
  - Ajan kendisine veya sisteme zarar verecek bir eylem önerse dahi Guardrail bunu anında veto eder (`approved_by_guardrails = False`).
- **Soğuma Süresi (Cooldown):** Arızalı konteynerlerin sonsuz yeniden başlatma döngüsüne (restart storm) girmemesi için 45 saniyelik bekleme süresi uygular.

### D. Execute (Uygulayıcı Ajan - `agents/executor.py`)
- Onaylanan eylemleri alt yapıya uygular:
  1. **Nginx Dinamik IP Engelleme:** `/etc/nginx/conf.d/blocklist.conf` dosyasına `deny <IP>;` satırını işler ve `nginx -s reload` sinyali gönderir (~45 ms).
  2. **Karantina Yönetimi:** Engellenen IP'lere 30 saniyelik TTL (Time-To-Live) süresi tanımlar. Süre dolduğunda kural otomatik kaldırılır ve kaynak serbest bırakılır.
  3. **Yedek Servise Yönlendirme:** Ana ödeme servisi çöktüğünde Sipariş servisinin hedef adresini anında Warm Standby olan `payment-backup` servisine çevirir.

---

## 3. Kendi Kendini İyileştirme (Self-Healing) Mekanizması

Ödeme altyapısında yüksek erişilebilirlik (High Availability) için aktif-pasif Warm Standby modeli kurulmuştur:

```mermaid
sequenceDiagram
    autonumber
    actor User as Müşteri
    participant Gateway as Nginx Gateway
    participant Order as order-service
    participant PayPrimary as payment-service (Ana)
    participant PayBackup as payment-backup (Yedek)
    participant Agent as Otonom Ajan (MAPE-K)

    User->>Gateway: POST /orders
    Gateway->>Order: Sipariş İsteği
    Order->>PayPrimary: POST /pay (500 Arıza Enjeksiyonu!)
    PayPrimary-->>Order: 500 Internal Server Error
    
    Agent->>PayPrimary: GET /health (Sağlık Kontrolü Başarısız!)
    Agent->>Order: POST /admin/payment-target -> payment-backup
    Note over Order,PayBackup: Trafik anında yedek servise aktarıldı
    
    User->>Gateway: POST /orders (Tekrar)
    Gateway->>Order: Sipariş İsteği
    Order->>PayBackup: POST /pay
    PayBackup-->>Order: 200 OK (Ödeme Başarılı)
    Order-->>User: 200 OK (Sipariş Onaylandı)
```

---

## 4. Donanım ve Model Seçimi Gerekçesi

- **Model:** `llama3.2:3b` (Meta Llama 3.2 3B Parametre)
- **Neden 3B Model?**
  - Tipik öğrenci ve geliştirici bilgisayarlarında (6 GB VRAM) yerel olarak, GPU üzerinde sıfır API maliyetiyle çalışabilir.
  - Ortalama yanıt süresi: **1.1 – 2.0 saniye**. Bu süre 3 saniyelik savunma pencereleri için gerçek zamanlı karar almaya elverişlidir.
  - Verilen yapısal göstergelerle birlikte güçlü Türkçe muhakeme ve Scratchpad yeteneği sunar.
