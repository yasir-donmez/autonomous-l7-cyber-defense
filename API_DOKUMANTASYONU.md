# 📡 API Dokümantasyonu (REST API Reference)

Bu doküman, Otonom Savunma Sistemi kapsamında sunulan tüm REST API uç noktalarını listeler.

---

## 1. Savunma Ajanı API'si (`http://localhost:8000`)

### `GET /health`
Ajan servisinin genel sağlık durumunu döner.
- **Yanıt:**
  ```json
  { "service": "defense-agent", "status": "healthy" }
  ```

### `GET /api/dashboard/stats`
Son 3 saniyelik pencere istatistiklerini ve geçmiş 30 pencerenin trafik verisini döner.
- **Yanıt:**
  ```json
  {
    "latest_window": {
      "total_requests": 14,
      "req_per_sec": 4.7,
      "unique_ips": 1,
      "error_rate": 1.0,
      "auth_fail_rate": 1.0
    },
    "history": [ ... ]
  }
  ```

### `GET /api/dashboard/cycles`
Gruplanmış MAPE-K döngü kayıtlarını (Gözlem, Teşhis, Müdahale, Uygulayıcı latansları ve LLM Scratchpad düşünce akışını) döner.
- **Yanıt:**
  ```json
  {
    "cycles": [
      {
        "cycle_id": 23,
        "formatted_time": "09:40:15",
        "total_duration_ms": 2181.6,
        "threat_detected": true,
        "threat_type": "BRUTEFORCE",
        "observer_step": { "duration_ms": 29.4, "summary": "12 istek, 1 IP" },
        "diagnostician_step": {
          "duration_ms": 2146.6,
          "summary": "BRUTEFORCE (Güven: %80)",
          "thought": "Trafikte 401 yetki hatalarının yüksek oranı ve tek IP yoğunluğu var..."
        },
        "responder_step": { "duration_ms": 0.0, "summary": "1 eylem planlandı" },
        "executor_step": { "duration_ms": 5.5, "summary": "Nginx kuralı uygulandı" }
      }
    ],
    "total_cycles_count": 23
  }
  ```

### `GET /api/dashboard/topology`
Mikroservislerin canlı sağlık durumunu, Warm Standby durumunu ve aktif blok sayısını döner.
- **Yanıt:**
  ```json
  {
    "services": {
      "auth-service": true,
      "order-service": true,
      "payment-service": true,
      "payment-backup": true
    },
    "payment_backup_active": false,
    "active_blocks_count": 1
  }
  ```

### `GET /api/dashboard/events`
Aktif güvenlik vakalarını ve Nginx karantina listesindeki IP'lerin kalan sürelerini döner.
- **Yanıt:**
  ```json
  {
    "events": [ ... ],
    "active_quarantines": {
      "172.18.0.8": 1792489245.44
    }
  }
  ```

---

## 2. Simülasyon API'leri (Tetikleyiciler)

### `POST /api/simulation/attack`
Attacker konteynerine saldırı simülasyonu başlatma emri gönderir.
- **Parametreler:**
  - `attack_type`: `dos` | `bruteforce` | `scan` | `flash_crowd`
  - `duration`: Saniye cinsinden süre (Örn: 6)
  - `rps`: Saniye başına istek sayısı (Örn: 60)

### `POST /api/simulation/chaos`
Ödeme servisine hata enjeksiyonu yapar veya sistemi iyileştirir.
- **Parametreler:**
  - `mode`: `fail` (500 hatası) | `recover` (normale dönüş) | `latency` (gecikme enjeksiyonu)

---

## 3. Nginx Gateway (`http://localhost:80`)

- **POST /auth/login:** Kimlik doğrulama isteği (`username`, `password`)
- **GET /auth/verify:** Token doğrulama
- **GET /orders:** Sipariş listesi ve dinamik ödeme yönlendirmesi
- **POST /orders:** Yeni sipariş oluşturma (Arka planda `/pay` servisini tetikler)
