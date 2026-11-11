# 🌐 Yeni Nesil Siber Saldırı ve Trafik Simülasyon Altyapısı (v2)

Bu dizin, **doc/TRAFIK_TASARIMI.md** belgesinde tasarlanan çok vektörlü L7 siber saldırı, gerçekçi müşteri davranışı simülasyonu ve CyberHybridNet veri üretim boru hattını içerir.

---

## 🏗️ Mimari ve Dizin Yapısı

```
simulation/v2/
  ├── Dockerfile                # Araç konteyneri (k6, ffuf, hydra, slowhttptest, sqlmap, Python 3.11)
  ├── requirements.txt          # Python kütüphaneleri (httpx, pyyaml, pydantic, numpy)
  ├── config.py                 # URL, log ve dizin konfigürasyonu
  ├── schema.py                 # Pydantic tabanlı senaryo YAML şeması
  ├── validator.py              # Senaryo YAML doğrulayıcısı (Türkçe detaylı hata raporu)
  ├── normal_traffic.py         # 5 persona tabanlı meşru müşteri simülatörü
  ├── scenario_runner.py        # Eşzamanlı arka plan trafiğiyle senaryo koşturucu
  ├── run_simulation.py         # TEK KOMUTLA tüm hattı çalıştıran ana giriş betiği
  ├── drivers/                  # Saldırı araçları sürücüleri
  │     ├── base_driver.py      # Temel soyut sınıf
  │     ├── python_driver.py    # Asenkron yüksek hızlı saldırı motoru
  │     ├── k6_driver.py        # k6 yük ve DoS sürücüsü
  │     ├── ffuf_driver.py      # ffuf zafiyet tarama sürücüsü
  │     ├── hydra_driver.py     # Hydra kaba kuvvet sürücüsü
  │     ├── slowhttp_driver.py  # slowhttptest Slowloris sürücüsü
  │     └── sqlmap_driver.py    # sqlmap SQLi tarama sürücüsü
  ├── scenarios/                # 12 adet doğrulanmış senaryo YAML tanımı
  │     ├── normal_baseline.yaml
  │     ├── flash_crowd.yaml
  │     ├── dos_pulsating.yaml
  │     ├── dos_k6_flood.yaml
  │     ├── dos_slowhttptest.yaml
  │     ├── bruteforce_sqli.yaml
  │     ├── bruteforce_hydra.yaml
  │     ├── scanning_owasp.yaml
  │     ├── scanning_ffuf.yaml
  │     ├── scanning_sqlmap.yaml
  │     ├── malware_c2_exfil.yaml
  │     └── api_scraping_sample.yaml  # Sıfır kod değişikliği yeni saldırı kanıtı!
  └── pipeline/                 # Veri işleme ve tensör üretim boru hattı
        ├── manifest.py         # Loglardan bağımsız zemin gerçeği manifestosu
        ├── log_collector.py    # Nginx access.json.log toplayıcı ve temizleyici
        ├── labeler.py          # İstemci merkezli (IP-centric) otomatik etiketleyici
        ├── dataset_builder.py  # Canlı kodla (agents.ml.features) sekans tensörü üretici
        └── splitter.py         # %70 Eğitim, %15 Doğrulama, %15 Test ayrımı
```

---

## 🚀 Nasıl Çalıştırılır?

### 1. Hızlı Doğrulama Koşusu (Quick Run - ~1 dakika)
Tüm 12 senaryoyu, eşzamanlı normal trafiği, etiketlemeyi ve veri seti üretimini hızlıca doğrulamak için:
```bash
python simulation/v2/run_simulation.py --quick
```

### 2. Tam Üretim Koşusu (Full Dataset Run)
Belirtilen sürelere ve tam üretim parametrelerine göre tam veri kümesini üretmek için:
```bash
python simulation/v2/run_simulation.py --full --target http://localhost:80
```

### 3. Tekil Senaryo Doğrulama
Herhangi bir senaryoyu tek başına test etmek veya şemasını doğrulamak için:
```bash
# Şemayı denetleme:
python simulation/v2/validator.py simulation/v2/scenarios/dos_pulsating.yaml

# Senaryoyu tek başına çalıştırma:
python -c "import asyncio; from simulation.v2.scenario_runner import ScenarioRunner; runner = ScenarioRunner('http://localhost:80'); asyncio.run(runner.run('simulation/v2/scenarios/dos_pulsating.yaml'))"
```

---

## ➕ Yeni Bir Saldırı Senaryosu Nasıl Eklenir? (Sıfır Kod Değişikliği!)

Sisteme jürinin veya hocanın isteyeceği yeni bir saldırı türü eklemek için **Python kodunda hiçbir değişiklik yapmaya gerek yoktur.** Tek yapılması gereken `simulation/v2/scenarios/` dizinine yeni bir `.yaml` dosyası bırakmaktır:

Örnek: `simulation/v2/scenarios/yeni_saldiri.yaml`:
```yaml
name: "yeni_saldiri_adi"
description: "Saldırının Türkçe açıklaması"
category: "DOS"  # veya BRUTEFORCE, SCANNING, MALWARE, API_SCRAPING vb.
duration_seconds: 15
seed: 999
target:
  endpoint: "/orders"
  method: "POST"
driver:
  type: "python_custom"  # veya k6, ffuf, hydra, slowhttptest, sqlmap
  rps: 45.0
  concurrency: 5
client:
  ip_pool:
    - "192.0.2.111"
  ip_mode: "single"
metadata:
  note: "Yeni eklenen saldırı açıklaması"
```

Dosyayı eklediğiniz anda `run_simulation.py` bu senaryoyu otomatik olarak keşfeder, çalıştırır, Nginx loglarını toplar ve yeni veri kümesine katar.
