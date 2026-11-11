"""
simulation/v2/config.py
~~~~~~~~~~~~~~~~~~~~~~~
Yeni Trafik ve Saldırı Simülasyonu Altyapı Konfigürasyonu:
  - Nginx Gateway ve mikroservis URL adresleri,
  - Senaryo, log, manifesto ve veri kümesi dizin yolları,
  - Rastgelelik tohumu (seed) ve varsayılan pencere parametreleri.
"""
import os
from pathlib import Path

# Temel Dizinler
BASE_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = BASE_DIR.parent.parent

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

# Sınıf İsimleri (CyberHybridNet ile birebir uyumlu)
ATTACK_CLASSES = [
    "NORMAL",
    "FLASH_CROWD",
    "DOS",
    "BRUTEFORCE",
    "SCANNING",
    "MALWARE"
]

# Canlı Model Sekans ve Pencere Ayarları
DEFAULT_WINDOW_SECONDS = 3.0
DEFAULT_SEQ_LEN = 8
DEFAULT_NUM_FEATURES = 24
