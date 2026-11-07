import os

# LLM Backend Settings
OLLAMA_BASE_URL = os.getenv("OLLAMA_BASE_URL", "http://host.docker.internal:11434")
OLLAMA_MODEL = os.getenv("OLLAMA_MODEL", "qwen3:4b")  # Primary: qwen3:4b, fallback: qwen2.5:3b, llama3.2:3b
LLM_TIMEOUT = float(os.getenv("LLM_TIMEOUT", "25.0"))
LLM_KEEP_ALIVE = os.getenv("LLM_KEEP_ALIVE", "60m")
LLM_NUM_CTX = int(os.getenv("LLM_NUM_CTX", "4096"))
LLM_NUM_PREDICT = int(os.getenv("LLM_NUM_PREDICT", "384"))
LLM_NUM_THREAD = int(os.getenv("LLM_NUM_THREAD", "4"))
LLM_TEMPERATURE = float(os.getenv("LLM_TEMPERATURE", "0.1"))
LLM_THINKING = os.getenv("LLM_THINKING", "false").lower() in ("true", "1")

# Agent ReAct and Scheduling Settings
AGENT_MAX_STEPS = int(os.getenv("AGENT_MAX_STEPS", "4"))
MAX_REVISION_TURNS = int(os.getenv("MAX_REVISION_TURNS", "2"))
ROUTINE_INTERVAL_SECONDS = int(os.getenv("ROUTINE_INTERVAL_SECONDS", "30"))

# Log and Gateway Settings
LOG_FILE_PATH = os.getenv("LOG_FILE_PATH", "/var/log/nginx/access.json.log")
BLOCKLIST_FILE_PATH = os.getenv("BLOCKLIST_FILE_PATH", "/etc/nginx/conf.d/blocklist.conf")
RATELIMIT_FILE_PATH = os.getenv("RATELIMIT_FILE_PATH", "/etc/nginx/conf.d/ratelimit.conf")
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
