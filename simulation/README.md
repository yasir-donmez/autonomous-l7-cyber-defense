# 🌐 Siber Saldırı ve Trafik Simülasyon Altyapısı

Bu dizin, [doc/TRAFIK_VE_SALDIRI_KURGUSU.md](../doc/TRAFIK_VE_SALDIRI_KURGUSU.md) belgesinde tanımlanan L7 siber saldırı, Poisson dağılımlı meşru müşteri davranışı ve sızıntısız veri üretim boru hattını içerir.

---

## 🏗️ Dizin Yapısı

```
simulation/
  ├── Dockerfile                # Araç konteyneri (k6, ffuf, hydra, slowhttptest, sqlmap, Python 3.11)
  ├── requirements.txt          # Python bağımlılıkları (httpx, pyyaml, pydantic, numpy)
  ├── config.py                 # URL, log, BENIGN_IP_POOL ve 6 kanonik sınıf tanımı
  ├── schema.py                 # Pydantic senaryo şeması (NORMAL, FLASH_CROWD, L7_DOS, BRUTE_FORCE, WEB_SCAN, C2_EXFIL)
  ├── validator.py              # YAML doğrulayıcı
  ├── normal_traffic.py         # 4 personalı Poisson meşru trafik ve flash crowd simülatörü
  ├── scenario_runner.py        # Eşzamanlı arka plan trafiğiyle senaryo yürütücü
  ├── run_simulation.py         # Tek komutla tam simülasyon ve veri boru hattı
  ├── drivers/                  # Hibrit saldırı sürücüleri (Python, k6, ffuf, hydra, slowhttptest, sqlmap)
  ├── scenarios/                # 14 doğrulanmış L7 senaryo YAML tanımı
  └── pipeline/                 # Manifesto, log toplayıcı, etiketleyici, tensör derleyici ve grup bölme
```

---

## 🚀 Çalıştırma Komutları

```bash
# Tüm senaryoları doğrula (14/14):
python -m simulation.validator

# Hızlı doğrulama koşusu:
python -m simulation.run_simulation --quick --target http://localhost:80

# Tam üretim koşusu:
python -m simulation.run_simulation --full --rounds 2 --target http://localhost:80

# Tekil senaryo çalıştırma:
python -m simulation.scenario_runner --scenario simulation/scenarios/dos_http_flood_single.yaml --target http://localhost:80 --concurrent-normal
```
