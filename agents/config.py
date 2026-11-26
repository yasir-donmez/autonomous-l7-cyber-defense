"""
agents.config
~~~~~~~~~~~~~
Otonom Siber Savunma Sistemi Konfigürasyonu ve Ortam Değişkenleri:
  1. Tekil Zamanlama ve Sekans Ayarları:
     - WINDOW_SIZE_SECONDS: Nginx log okuma ve döngü adımı (varsayılan: 3 sn).
     - SEQ_LEN: CyberHybridNet zamansal girdi uzunluğu (varsayılan: 8 adım).
     - SEQUENCE_WINDOW_SECONDS: Tekil kayan bellek penceresi (8 x 3s = 24 sn).
     - NUM_FEATURES: Adım başına öznitelik vektör boyutu (24).
  2. Ağ, Gateway & Log Ayarları.
  3. Nöral Güven Kapısı (Confidence Gate) ve Beaconing Sınırları.
  4. Kırmızı Çizgi Güvenlik Duvarı (ALLOWLIST) & Self-Healing Ayarları.
"""
import os

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

# Tekil Pencereleme ve Sekans Ayarları (3s adım x 8 adım = 24s kayan ufuk)
WINDOW_SIZE_SECONDS = int(os.getenv("WINDOW_SIZE_SECONDS", "3"))
SEQ_LEN = int(os.getenv("SEQ_LEN", "8"))
NUM_FEATURES = int(os.getenv("NUM_FEATURES", "24"))
SEQUENCE_WINDOW_SECONDS = float(SEQ_LEN * WINDOW_SIZE_SECONDS)

# Log ve Gateway Ayarları
LOG_FILE_PATH = os.getenv("LOG_FILE_PATH", "/var/log/nginx/access.json.log")
BLOCKLIST_FILE_PATH = os.getenv("BLOCKLIST_FILE_PATH", "/etc/nginx/conf.d/blocklist.conf")
RATELIMIT_FILE_PATH = os.getenv("RATELIMIT_FILE_PATH", "/etc/nginx/conf.d/ratelimit.conf")
NGINX_CONTAINER_NAME = os.getenv("NGINX_CONTAINER_NAME", "nginx-gateway")

# Beaconing / Periyodiklik Parametreleri (adli öznitelikler ve gözlemci özeti için)
BEACON_MIN_SAMPLES = int(os.getenv("BEACON_MIN_SAMPLES", "5"))
BEACON_MAX_CV = float(os.getenv("BEACON_MAX_CV", "0.15"))
BEACON_MIN_MEAN_INTERVAL = float(os.getenv("BEACON_MIN_MEAN_INTERVAL", "0.2"))
BEACON_MAX_MEAN_INTERVAL = float(os.getenv("BEACON_MAX_MEAN_INTERVAL", "10.0"))

# Nöral Güven Kapısı Eşikleri (VerifierAgent)
CONFIDENCE_LOW_THRESHOLD = float(os.getenv("CONFIDENCE_LOW_THRESHOLD", "0.65"))
CONFIDENCE_HIGH_THRESHOLD = float(os.getenv("CONFIDENCE_HIGH_THRESHOLD", "0.82"))

# Self-Healing & Karantina Süreleri
HEALTH_CHECK_INTERVAL = int(os.getenv("HEALTH_CHECK_INTERVAL", "5"))
DEFAULT_QUARANTINE_TTL = int(os.getenv("DEFAULT_QUARANTINE_TTL", "30"))

# Kırmızı Çizgi Güvenlik Duvarı (Asla engellenemeyecek veya izole edilemeyecek bileşenler)
ALLOWLIST = {
    "127.0.0.1",
    "::1",
    "localhost",
    "gateway",
    "nginx-gateway",
    "auth-service",
    "order-service",
    "payment-service",
    "defense-agent",
    "host.docker.internal",
    "cyber-simulation",
    "simulation",
}

_EXTRA_IPS = os.getenv("ALLOWLIST_IPS", "")
if _EXTRA_IPS:
    ALLOWLIST.update(ip.strip() for ip in _EXTRA_IPS.split(",") if ip.strip())

# Servis Sağlık Kontrolü Hedefleri
SERVICE_HEALTH_TARGETS = {
    "auth-service": os.getenv("AUTH_SERVICE_URL", "http://auth-service:8000/health"),
    "order-service": os.getenv("ORDER_SERVICE_URL", "http://order-service:8000/health"),
    "payment-service": os.getenv("PAYMENT_SERVICE_URL", "http://payment-service:8000/health"),
}

# Hassas / Yüksek Riskli Veri Uç Noktaları
SENSITIVE_ENDPOINTS = {
    ep.strip()
    for ep in os.getenv(
        "SENSITIVE_ENDPOINTS",
        "/orders/export,/export,/internal,/actuator,/admin/backup.sql,/database.sql,/dump.sql,/.env,/.git",
    ).split(",")
    if ep.strip()
}
