# 04. Siber Savunma Ajanları ve Karar Mekanizması

## 1. Savunma Hattı Bileşenleri ve Rolleri

Otonom siber savunma sistemi, her 3 saniyede bir kesintisiz çalışan tekil bir savunma işçisi (`continuous_defense_worker`) etrafında yapılandırılmış 5 temel bileşenden oluşur:

```
                  ┌─────────────────────────────────────────┐
                  │ 1. Gözlemci (Observer)                  │
                  │    3s Nginx loglarını okur,             │
                  │    istemci matrisini ve telemetriyi     │
                  │    özetler.                             │
                  └────────────────────┬────────────────────┘
                                       │
                                       ▼
                  ┌─────────────────────────────────────────┐
                  │ 2. Teşhis Analisti (Diagnostician)      │
                  │    8 zaman adımlı 24B öznitelik         │
                  │    tensörünü CyberHybridNet modeline    │
                  │    verir; Softmax ve Attention üretir.  │
                  └────────────────────┬────────────────────┘
                                       │
                                       ▼
                  ┌─────────────────────────────────────────┐
                  │ 3. Güvenlik Denetçisi (Verifier)        │
                  │    Allowlist kırmızı çizgisini ve       │
                  │    nöral güven eşiklerini denetler.     │
                  └────────────────────┬────────────────────┘
                                       │
                                       ▼
                  ┌─────────────────────────────────────────┐
                  │ 4. Müdahale Planlayıcısı (Responder)    │
                  │    Eylem tekliflerini (ActionProposal)  │
                  │    somutlaştırır.                       │
                  └────────────────────┬────────────────────┘
                                       │
                                       ▼
                  ┌─────────────────────────────────────────┐
                  │ 5. İcra Motoru (Executor)               │
                  │    Nginx blocklist.conf yazar, reload   │
                  │    eder, süresi dolan IP'leri affeder.  │
                  └─────────────────────────────────────────┘
```

---

## 2. Nöral Güven Eşikleri ve Karar Kademesi

`CyberHybridNet` derin öğrenme modelinin ürettiği Softmax olasılık çıktısındaki en yüksek sınıf güven skoru ($conf \in [0.0, 1.0]$), Güvenlik Denetçisi tarafından 3 kademeli nöral güvenlik kapısından geçirilir:

1. **Düşük Güven ($conf < 0.65$):**
   * **Hüküm:** `DOWNGRADED` (Hafifletildi)
   * **Onaylanan Eylem:** `observe` (Gözlem modunda kal, müdahale etme).
   * **Mantık:** Modelin emin olmadığı durumlarda yanlış alarmı (False Positive) önlemek için aktif savunma eylemi engellenir.
2. **Orta Güven ($0.65 \le conf < 0.82$):**
   * **Hüküm:** `DOWNGRADED` (Hafifletildi)
   * **Onaylanan Eylem:** `rate_limit` (İhtiyati Hız Sınırlaması).
   * **Mantık:** Şüphe vardır ancak tam engelleme için risklidir. IP tamamen yasaklanmaz, Nginx üzerinde saniyede azami 2 istek sınırına (`2 req/s`) tabi tutulur.
3. **Yüksek Güven ($conf \ge 0.82$):**
   * **Hüküm:** `APPROVED` (Onaylandı)
   * **Onaylanan Eylem:** Analistin önerdiği eylem (DoS, Brute-Force ve Tarama için `block_at_gateway`; Zararlı Yazılım için `isolate`).
   * **Mantık:** Tehdit adli delillerle doğrulanmıştır; tam koruma eylemi icra edilir.
4. **Meşru Trafik (`NORMAL` veya `FLASH_CROWD`):**
   * **Hüküm:** `APPROVED`
   * **Onaylanan Eylem:** `observe` (Kesintisiz serbest akış, 0 engelleme).

---

## 3. Aşılmaz Güvenlik Kuralları (Guardrails ve Kırmızı Çizgiler)

Yapay zekanın hatalı bir kararla sistemi kilitlemesini (kendi kendine zarar verme / self-harm) önlemek için kod düzeyinde çalışan aşılmaz kırmızı çizgi kuralları tanımlanmıştır:

### Kural 1: Kritik Altyapı Koruma Listesi (Allowlist)
* **Kaynak:** [`agents/config.py`](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/agents/config.py), [`agents/security.py`](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/agents/security.py) (`check_allowlist`), [`agents/verifier.py`](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/agents/verifier.py), [`agents/executor.py`](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/agents/executor.py)
* `ALLOWLIST` kümesinde yer alan bileşenler (`127.0.0.1`, `::1`, `localhost`, `gateway`, `nginx-gateway`, `auth-service`, `order-service`, `payment-service`, `defense-agent`, `host.docker.internal`, `cyber-simulation-v2`, `simulation`) **asla engellenemez ve asla izole edilemez**.
* Model bu IP'lerden birini suçlasa dahi, `check_allowlist` fonksiyonu durumu yakalar; Denetçi kararı anında **`VETOED`** eder ve `is_red_line_rejection = True` olarak günlüğe işler.

### Kural 2: Blok Taşkını Koruması (Anti-Flood Guardrail)
* **Kaynak:** [`agents/executor.py`](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/agents/executor.py)
* Sistem, son 60 saniye içinde en fazla 30 yeni IP adresini engelleyebilir (`len(recent_block_timestamps) >= 30`).
* Zaten karantinada olan IP'ler tekrar geldiğinde TTL süresi uzatılır ancak kota tüketilmez.
* 60 saniyede 30 engelleme sınırına ulaşıldığında, ağın kararlılığını korumak ve olası bir kural taşkınını önlemek için sonraki engelleme talepleri kod seviyesinde reddedilir.

### Kural 3: Geçersiz IP Formatı Doğrulaması
* **Kaynak:** [`agents/executor.py`](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/agents/executor.py)
* Standart IPv4 veya IPv6 adres formatına uymayan geçersiz metinler engelleme listesine yazılamaz.

### Kural 4: Nöral Güven Eşik Kademesi
* **Kaynak:** [`agents/verifier.py`](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/agents/verifier.py)
* Modelin güven skoru adli delil seviyesiyle eşleştirilir; eşik altındaki şüpheli trafik doğrudan bloklanmayıp gözleme veya hız sınırına yönlendirilir.

---

## 4. Canlı Web Paneli Telemetri Akışı (`LiveTelemetryStream`)

Web kontrol panelinde ([`dashboard/src/app/page.tsx`](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/dashboard/src/app/page.tsx)), eski yapay ReAct düşünce kartları yerine doğrudan modelin iç hesaplamalarını yansıtan **`LiveTelemetryStream`** canlı telemetri akışı yer alır:

* **Sınıf Olasılıkları Dağılımı:** 6 sınıfın Softmax yüzdelerini gösteren dinamik çubuklar (en yüksek olasılığa sahip kazanan sınıf öne çıkar ve parlar).
* **8 Zaman Adımı Attention Sparkline:** 8 zaman adımının hangisinin saldırının tepe noktası olduğunu görselleştiren 8 sütunlu histogram.
* **Adli Öznitelikler:** İstek hızı (RPS), 5s Zirve, Shannon Entropisi, Varyasyon Katsayısı ($CV$), 401/404 hata oranları.
* **Denetçi Kontrol Listesi:**
  * `1. Altyapı Koruma (Allowlist):` Hedef IP'nin kritik sistem parçası olup olmadığı denetlenir.
  * `2. Denetim & Eylem Doğrulama:` Denetçinin nihai hükmü ve onaylanan eylem (`ONAYLANDI`, `HAFİFLETİLDİ`, `VETO EDİLDİ`).
  * `3. Nöral Güven Eşiği (0.65 / 0.82):` Modelin gerçek güven skoru yüzdesi ve ait olduğu eşik kademesi (`≥ 0.82 YÜKSEK GÜVEN`, `0.65-0.82 ORTA GÜVEN`, `< 0.65 DÜŞÜK GÜVEN`).
* **Okunabilirlik İlkesi:** Sakin trafikte ekranı gürültüye boğmamak için `NORMAL` satırlar sönük (%65 opaklık), saldırı anındaki tehdit satırları ise canlı parlayan renklerle listelenir.

---

## 5. Karantina Yönetimi ve Süre Aşımı (TTL)

Nginx üzerinde engellenen IP'lere varsayılan olarak 30 saniyelik karantina süresi (`DEFAULT_QUARANTINE_TTL = 30`) tanımlanır:

* **Kaynak Kodlar:** [`agents/executor.py`](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/agents/executor.py), [`agents/state.py`](file:///c:/Users/Yasir/Projelerim/bitirme_projesi/agents/state.py)
* `Executor.process_quarantines()` metodu her 3 saniyede bir süresi dolan IP'leri tespit eder.
* Süresi dolan IP'ler `blocklist.conf` dosyasından silinir ve Nginx yeniden yüklenerek (reload) IP'nin engeli güvenle kaldırılır.
* Bu mekanizma sayesinde geçici bot/tarama atakları yatıştıktan sonra masum veya dinamik IP kullanıcılarının kalıcı olarak sistem dışında kalması engellenir.
