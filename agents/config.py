"""
Sistem Konfigürasyonu ve Ortam Değişkenleri:

Bu modül, otonom savunma sisteminin tüm bileşenleri için gerekli ayarları yönetir:
  1. Zamanlama, Pencereleme ve Sekans Ayarları:
     - WINDOW_SIZE_SECONDS: Nginx log okuma ve döngü penceresi (varsayılan: 3 sn).
     - SEQ_LEN: CyberHybridNet derin öğrenme girdi sekans uzunluğu (varsayılan: 8 adım).
     - NUM_FEATURES: Giriş öznitelik boyutu (varsayılan: 24).
     - BEHAVIOR_WINDOW_SECONDS: IP başına kayan bellek penceresi boyutu (varsayılan: 30 sn).
  2. Ağ, Gateway & Log Ayarları:
     - LOG_FILE_PATH, BLOCKLIST_FILE_PATH, RATELIMIT_FILE_PATH, NGINX_CONTAINER_NAME.
  3. Kırmızı Çizgi Güvenlik Duvarı:
     - ALLOWLIST: Asla engellenemeyecek veya izole edilemeyecek kritik altyapı bileşenleri.
  4. Sağlık Kontrolü ve Kendi Kendini İyileştirme (Self-Healing):
     - SERVICE_HEALTH_TARGETS, ORDER_ADMIN_URL, DEFAULT_QUARANTINE_TTL.
"""
import os

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

# Windowing and Sequence Settings (Configurable, defaults aligned with trained CyberHybridNet)
WINDOW_SIZE_SECONDS = int(os.getenv("WINDOW_SIZE_SECONDS", "3"))
SEQ_LEN = int(os.getenv("SEQ_LEN", "8"))
NUM_FEATURES = int(os.getenv("NUM_FEATURES", "24"))

# Log and Gateway Settings
LOG_FILE_PATH = os.getenv("LOG_FILE_PATH", "/var/log/nginx/access.json.log")
BLOCKLIST_FILE_PATH = os.getenv("BLOCKLIST_FILE_PATH", "/etc/nginx/conf.d/blocklist.conf")
RATELIMIT_FILE_PATH = os.getenv("RATELIMIT_FILE_PATH", "/etc/nginx/conf.d/ratelimit.conf")
NGINX_CONTAINER_NAME = os.getenv("NGINX_CONTAINER_NAME", "nginx-gateway")

# --- Davranış kanıt motoru eşikleri (agents/behavior.py) ---
BEHAVIOR_WINDOW_SECONDS = float(os.getenv("BEHAVIOR_WINDOW_SECONDS", "30"))

# BRUTEFORCE: tek kaynaktan 401 sayısı ve o kaynağın isteklerindeki 401 oranı
BF_MIN_401 = int(os.getenv("BF_MIN_401", "8"))
BF_MIN_401_RATIO = float(os.getenv("BF_MIN_401_RATIO", "0.5"))

# SCANNING: tek kaynaktan farklı yollara 404 sayısı ve 404 oranı
SCAN_MIN_UNIQUE_404_PATHS = int(os.getenv("SCAN_MIN_UNIQUE_404_PATHS", "8"))
SCAN_MIN_404_RATIO = float(os.getenv("SCAN_MIN_404_RATIO", "0.5"))

# DOS: tek kaynağın herhangi bir 5 sn içindeki istek sayısı ve toplam trafikteki payı
DOS_MIN_REQ_5S = int(os.getenv("DOS_MIN_REQ_5S", "75"))
DOS_MIN_SHARE = float(os.getenv("DOS_MIN_SHARE", "0.4"))

# MALWARE beaconing: (kaynak, yol) akışı başına örnek sayısı, CV ve ortalama aralık sınırları
BEACON_MIN_SAMPLES = int(os.getenv("BEACON_MIN_SAMPLES", "8"))
BEACON_MAX_CV = float(os.getenv("BEACON_MAX_CV", "0.12"))
BEACON_MIN_MEAN_INTERVAL = float(os.getenv("BEACON_MIN_MEAN_INTERVAL", "0.2"))
BEACON_MAX_MEAN_INTERVAL = float(os.getenv("BEACON_MAX_MEAN_INTERVAL", "10.0"))

# MALWARE exfiltration: hassas uç noktaya erişim sayısı ve ortalama yanıt boyutu
EXFIL_MIN_SENSITIVE_HITS = int(os.getenv("EXFIL_MIN_SENSITIVE_HITS", "2"))
EXFIL_MIN_AVG_BYTES = float(os.getenv("EXFIL_MIN_AVG_BYTES", "8000"))

# FLASH_CROWD (tehdit değil): toplam hız, tekil kaynak sayısı, baskın kaynak payı üst sınırı, hata oranı üst sınırı
FC_MIN_TOTAL_REQ_5S = int(os.getenv("FC_MIN_TOTAL_REQ_5S", "100"))
FC_MIN_SOURCES = int(os.getenv("FC_MIN_SOURCES", "10"))
FC_MAX_TOP_SHARE = float(os.getenv("FC_MAX_TOP_SHARE", "0.2"))
FC_MAX_ERROR_RATE = float(os.getenv("FC_MAX_ERROR_RATE", "0.05"))

# Self-Healing & Health Check Settings
HEALTH_CHECK_INTERVAL = int(os.getenv("HEALTH_CHECK_INTERVAL", "5"))
DEFAULT_QUARANTINE_TTL = int(os.getenv("DEFAULT_QUARANTINE_TTL", "30"))  # 30 seconds quarantine

# Critical Guardrail Allowlist
# Components in this list can NEVER be blocked or isolated!
ALLOWLIST = {
    "127.0.0.1",
    "::1",
    "localhost",
    "gateway",
    "nginx-gateway",
    "auth-service",
    "order-service",
    "payment-service",
    "payment-backup",
    "defense-agent",
    "host.docker.internal",
    "locust",
    "locust-traffic",
    "traffic-generator"
}

# Optional dynamic allowlist IPs from environment
_EXTRA_IPS = os.getenv("ALLOWLIST_IPS", "")
if _EXTRA_IPS:
    ALLOWLIST.update(ip.strip() for ip in _EXTRA_IPS.split(",") if ip.strip())

# Service Endpoints for Health Monitoring
SERVICE_HEALTH_TARGETS = {
    "auth-service": os.getenv("AUTH_SERVICE_URL", "http://auth-service:8000/health"),
    "order-service": os.getenv("ORDER_SERVICE_URL", "http://order-service:8000/health"),
    "payment-service": os.getenv("PAYMENT_SERVICE_URL", "http://payment-service:8000/health"),
    "payment-backup": os.getenv("PAYMENT_BACKUP_URL", "http://payment-backup:8000/health")
}

ORDER_ADMIN_URL = os.getenv("ORDER_ADMIN_URL", "http://order-service:8000/admin/payment-target")

# Configurable sensitive / high-risk endpoints for exfiltration policy
SENSITIVE_ENDPOINTS = set(
    ep.strip() for ep in os.getenv(
        "SENSITIVE_ENDPOINTS",
        "/orders/export,/export,/internal,/actuator,/admin/backup.sql,/database.sql"
    ).split(",") if ep.strip()
)
