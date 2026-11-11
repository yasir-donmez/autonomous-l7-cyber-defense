# ==============================================================================
# simulation/v2/Dockerfile
# ~~~~~~~~~~~~~~~~~~~~~~~~
# Çok Vektörlü Siber Saldırı ve Müşteri Trafiği Simülasyon Konteyneri:
#   - Python 3.11 çalışma ortamı
#   - Endüstri standardı araçlar: k6, ffuf, hydra, slowhttptest, sqlmap
#   - doc/TRAFIK_TASARIMI.md belgesine tam uyumlu
# ==============================================================================

FROM python:3.11-slim

WORKDIR /app

ENV DEBIAN_FRONTEND=noninteractive
ENV PYTHONUNBUFFERED=1

# 1. Temel sistem paketleri ve adli araçlar (Hydra, slowhttptest, curl)
RUN apt-get update -qq && \
    apt-get install -y -qq --no-install-recommends \
        curl \
        ca-certificates \
        tar \
        hydra \
        slowhttptest && \
    rm -rf /var/lib/apt/lists/*

# 2. ffuf ve k6 statik ikililerinin doğrudan kurulumu
RUN curl -sL https://github.com/ffuf/ffuf/releases/download/v2.1.0/ffuf_2.1.0_linux_amd64.tar.gz | tar -xz -C /usr/local/bin ffuf && \
    curl -sL https://github.com/grafana/k6/releases/download/v0.54.0/k6-v0.54.0-linux-amd64.tar.gz | tar -xz --strip-components=1 -C /usr/local/bin k6-v0.54.0-linux-amd64/k6 && \
    chmod +x /usr/local/bin/ffuf /usr/local/bin/k6

# 3. Python bağımlılıkları ve sqlmap
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt && \
    pip install --no-cache-dir sqlmap

# 4. Proje kodları
COPY . .

CMD ["tail", "-f", "/dev/null"]
