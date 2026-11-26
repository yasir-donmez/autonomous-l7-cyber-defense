"""
simulation/config.py
~~~~~~~~~~~~~~~~~~~~
Trafik ve Saldırı Simülasyonu Altyapı Konfigürasyonu:
  - Nginx Gateway ve mikroservis URL adresleri,
  - Senaryo, log, manifesto ve veri kümesi dizin yolları,
  - Meşru müşteri IP havuzu, rastgelelik tohumu ve L7 sınıf tanımları.
"""
import os
from pathlib import Path

# Temel Dizinler
BASE_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = BASE_DIR.parent

SCENARIOS_DIR = BASE_DIR / "scenarios"
DRIVERS_DIR = BASE_DIR / "drivers"
PIPELINE_DIR = BASE_DIR / "pipeline"

# Veri ve Log Yolları
DATA_OUTPUT_DIR = PROJECT_ROOT / "agents" / "ml" / "data"
MANIFEST_DIR = BASE_DIR / "manifests"
LOGS_DIR = BASE_DIR / "logs"

# Dizinlerin varlığını garantiye al
SCENARIOS_DIR.mkdir(parents=True, exist_ok=True)
MANIFEST_DIR.mkdir(parents=True, exist_ok=True)
LOGS_DIR.mkdir(parents=True, exist_ok=True)
DATA_OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

# Ağ Geçidi ve Hedef Servisler
GATEWAY_URL = os.getenv("GATEWAY_URL", "http://nginx-gateway:80")
LOCAL_GATEWAY_URL = os.getenv("LOCAL_GATEWAY_URL", "http://localhost:80")

# Canlı Sistem Nginx Erişim Logu Yolu
NGINX_LOG_PATH = os.getenv("NGINX_LOG_PATH", "/var/log/nginx/access.json.log")
HOST_NGINX_LOG_PATH = os.getenv("HOST_NGINX_LOG_PATH", "")

# Tekrarlanabilir Rastgelelik Tohumu (Seed)
DEFAULT_SEED = int(os.getenv("SIMULATION_SEED", "42"))

# Meşru Müşteri IP Havuzu (RFC 5737 TEST-NET-2, 45 IP)
BENIGN_IP_POOL = [f"198.51.100.{i}" for i in range(10, 55)]

# Kanonik L7 Sınıf İsimleri (CyberHybridNet 6 Sınıf Taksonomisi)
ATTACK_CLASSES = [
    "NORMAL",
    "FLASH_CROWD",
    "L7_DOS",
    "BRUTE_FORCE",
    "WEB_SCAN",
    "C2_EXFIL",
]

# Canlı Model Sekans ve Pencere Ayarları
DEFAULT_WINDOW_SECONDS = 3.0
DEFAULT_SEQ_LEN = 8
DEFAULT_NUM_FEATURES = 24
