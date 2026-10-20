import os

# LLM Backend Settings
OLLAMA_BASE_URL = os.getenv("OLLAMA_BASE_URL", "http://host.docker.internal:11434")
OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "llama3.2:3b")  # or qwen2.5:3b
LLM_TIMEOUT = float(os.getenv("LLM_TIMEOUT", "15.0"))

# Log and Gateway Settings
LOG_FILE_PATH = os.getenv("LOG_FILE_PATH", "/var/log/nginx/access.json.log")
BLOCKLIST_FILE_PATH = os.getenv("BLOCKLIST_FILE_PATH", "/etc/nginx/conf.d/blocklist.conf")
NGINX_CONTAINER_NAME = os.getenv("NGINX_CONTAINER_NAME", "nginx-gateway")

# Windowing Settings
WINDOW_SIZE_SECONDS = int(os.getenv("WINDOW_SIZE_SECONDS", "3"))

# Self-Healing & Health Check Settings
HEALTH_CHECK_INTERVAL = int(os.getenv("HEALTH_CHECK_INTERVAL", "5"))
DEFAULT_QUARANTINE_TTL = int(os.getenv("DEFAULT_QUARANTINE_TTL", "30"))  # 30 seconds quarantine

# Critical Guardrail Allowlist
# Components in this list can NEVER be blocked or isolated!
ALLOWLIST = {
    "127.0.0.1",
    "localhost",
    "gateway",
    "nginx-gateway",
    "auth-service",
    "order-service",
    "payment-service",
    "payment-backup",
    "defense-agent",
    "host.docker.internal"
}

# Service Endpoints for Health Monitoring
SERVICE_HEALTH_TARGETS = {
    "auth-service": os.getenv("AUTH_SERVICE_URL", "http://auth-service:8000/health"),
    "order-service": os.getenv("ORDER_SERVICE_URL", "http://order-service:8000/health"),
    "payment-service": os.getenv("PAYMENT_SERVICE_URL", "http://payment-service:8000/health"),
    "payment-backup": os.getenv("PAYMENT_BACKUP_URL", "http://payment-backup:8000/health")
}

ORDER_ADMIN_URL = os.getenv("ORDER_ADMIN_URL", "http://order-service:8000/admin/payment-target")
