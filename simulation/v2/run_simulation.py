"""
simulation/v2/run_simulation.py
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
Tek Komutla Tam Trafik Simülasyonu ve Veri Boru Hattı Giriş Betiği:
  - doc/TRAFIK_TASARIMI.md belgesine tam uyumlu çalışır.
  - Seçenek 1 uyarınca blocklist kalıntılarını temizler, logları sıfırlar.
  - Tüm senaryoları eşzamanlı meşru arka plan trafiğiyle koşturur.
  - Nginx loglarını toplar, zemin gerçeği manifestosuyla etiketler.
  - Canlı öznitelik koduyla (agents.ml.features) sekans tensörlerini ([N, 8, 24]) çıkarır.
  - %70 Eğitim, %15 Doğrulama, %15 Test (görülmemiş araçlar izole) ayrımı yapar.

Kullanım:
  python simulation/v2/run_simulation.py --quick
  python simulation/v2/run_simulation.py --full --rounds 3 --target http://localhost:80
"""
import sys
import time
import yaml
import argparse
import asyncio
from pathlib import Path
from typing import Dict, Any, List

from simulation.v2.config import (
    SCENARIOS_DIR,
    MANIFEST_DIR,
    DATA_OUTPUT_DIR,
    DEFAULT_SEED,
    GATEWAY_URL,
    LOCAL_GATEWAY_URL
)
from simulation.v2.validator import validate_all_scenarios
from simulation.v2.scenario_runner import ScenarioRunner
from simulation.v2.normal_traffic import BENIGN_IP_POOL
from simulation.v2.pipeline.manifest import ManifestManager, ScenarioManifestRecord
from simulation.v2.pipeline.log_collector import LogCollector
from simulation.v2.pipeline.labeler import GroundTruthLabeler
from simulation.v2.pipeline.dataset_builder import DatasetBuilder
from simulation.v2.pipeline.splitter import DatasetSplitter
from simulation.v2.schema import ScenarioConfig


async def execute_full_simulation(
    target_url: str = "http://localhost:80",
    scenarios_dir: Path = SCENARIOS_DIR,
    output_dir: Path = DATA_OUTPUT_DIR,
    duration_override: int = 0,
    rounds: int = 1,
    seed: int = DEFAULT_SEED
) -> Dict[str, Any]:
    print("================================================================================")
    print("  🌐 YENİ SİBER SALDIRI VE TRAFİK SİMÜLASYONU BORU HATTI (v2)")
    print(f"  Hedef: {target_url} | Tohum: {seed} | Turlar: {rounds} | Dizin: {scenarios_dir.name}")
    print("================================================================================\n")

    # 1. Senaryo YAML Doğrulama
    print("[1/6] Senaryo Dosyaları Doğrulanıyor...")
    invalid_count = validate_all_scenarios(scenarios_dir)
    if invalid_count > 0:
        raise ValueError(f"HATA: {invalid_count} adet geçersiz senaryo dosyası tespit edildi!")
    print("  [✓] Tüm senaryolar şemaya uygun ve geçerli.\n")

    # 2. Ön Temizlik (Kural 7 / Seçenek 1: Karantina kalıntılarını ve logları temizle)
    print("[2/6] Altyapı ve Nginx Logları Hazırlanıyor...")
    collector = LogCollector()
    collector.clear_nginx_log()
    manifest_mgr = ManifestManager(MANIFEST_DIR / "scenario_manifest.json")
    manifest_mgr.clear()
    print("  [✓] Nginx log dosyası ve manifesto sıfırlandı.\n")

    # 3. Senaryoları Sırayla Çalıştır
    print("[3/6] Simülasyon Senaryoları Koşturuluyor...")
    yaml_files = sorted(list(scenarios_dir.glob("*.yaml")) + list(scenarios_dir.glob("*.yml")))
    runner = ScenarioRunner(target_url=target_url)

    run_records = []
    total_requests_generated = 0
    run_seq_counter = 0

    for r_idx in range(1, rounds + 1):
        if rounds > 1:
            print(f"\n  >>> TUR {r_idx}/{rounds} BAŞLATILIYOR <<<")

        for idx, y_file in enumerate(yaml_files, 1):
            run_seq_counter += 1
            with open(y_file, "r", encoding="utf-8") as f:
                y_data = yaml.safe_load(f)

            if duration_override > 0:
                y_data["duration_seconds"] = max(3, duration_override)
            sc_cfg = ScenarioConfig(**y_data)

            # IP havuzunu ve etiketleri belirle
            if sc_cfg.category == "NORMAL":
                attacker_ips = []
                benign_ips = list(sc_cfg.client.ip_pool) if sc_cfg.client.ip_pool else list(BENIGN_IP_POOL[:15])
            elif sc_cfg.category == "FLASH_CROWD":
                attacker_ips = []
                benign_ips = list(sc_cfg.client.ip_pool) if sc_cfg.client.ip_pool else list(BENIGN_IP_POOL[:30])
            else:
                attacker_ips = list(sc_cfg.client.ip_pool) if sc_cfg.client.ip_pool else ["203.0.113.88"]
                benign_ips = list(BENIGN_IP_POOL[:15])

            is_concurrent = (sc_cfg.category != "NORMAL")
            print(f"  ({run_seq_counter}) {sc_cfg.name:<30} (Sınıf: {sc_cfg.category:<12} | Araç: {sc_cfg.driver.type:<12}) ...", end=" ", flush=True)

            t_start = time.time()
            res = await runner.run(sc_cfg, concurrent_normal_traffic=is_concurrent, normal_concurrency=6)
            t_end = time.time()

            atk_stats = res.get("attack_stats", {})
            total_requests_generated += atk_stats.get("total_sent", 0)
            norm_stats = res.get("normal_background_stats", {})
            total_requests_generated += norm_stats.get("total_sent", 0)

            manifest_record = ScenarioManifestRecord(
                run_id=f"run-{run_seq_counter:03d}-{sc_cfg.name}",
                scenario_name=sc_cfg.name,
                category=sc_cfg.category,
                start_time=t_start,
                end_time=t_end,
                duration_seconds=t_end - t_start,
                attacker_ips=attacker_ips,
                benign_ips=benign_ips,
                stats=atk_stats,
                tool=sc_cfg.driver.type,
                seed=seed + run_seq_counter
            )
            manifest_mgr.add_record(manifest_record)
            run_records.append(manifest_record)
            print(f"[TAMAMLANDI] ({t_end - t_start:.1f}s | {atk_stats.get('total_sent', 0)} saldırı, {norm_stats.get('total_sent', 0)} normal istek)")

    print(f"\n  [✓] Tüm senaryolar tamamlandı. Toplam üretilen HTTP istek sayısı: {total_requests_generated}\n")

    # 4. Nginx Loglarını Topla ve Etiketle
    print("[4/6] Nginx Logları Toplanıyor ve Zemin Gerçeği ile Etiketleniyor...")
    raw_logs = collector.read_all_logs()
    print(f"  * Nginx'ten toplanan ham JSON log satırı: {len(raw_logs)}")

    labeled_logs = GroundTruthLabeler.label_log_entries(raw_logs, manifest_mgr.records)
    label_distribution = {}
    for item in labeled_logs:
        lbl = item["label"]
        label_distribution[lbl] = label_distribution.get(lbl, 0) + 1
    print(f"  * İstemci merkezli etiket dağılımı: {label_distribution}\n")

    # 5. Canlı Kodla (agents.ml.features) Sekans Tensörlerini Çıkar
    print("[5/6] 24-Boyutlu Öznitelik ve [N, 8, 24] Sekans Tensörleri Üretiliyor...")
    builder = DatasetBuilder()
    X, y, ip_tags, scenario_tags = builder.build_dataset_from_labeled_logs(labeled_logs)
    print(f"  * Üretilen Tensör Matrisi (X): {X.shape}")
    print(f"  * Üretilen Etiketler (y)       : {y.shape}")

    # Ana veri setini kaydet
    out_npz = output_dir / "cyber_traffic_sequences.npz"
    out_csv = output_dir / "cyber_traffic_summary.csv"
    save_res = builder.save_dataset(X, y, ip_tags, scenario_tags, out_npz, out_csv)
    print(f"  [✓] Ana veri kümesi kaydedildi: {out_npz.name}\n")

    # 6. Eğitim, Doğrulama ve Test Kümelerine Böl (%70 / %15 / %15)
    print("[6/6] Veri Kümeleri Bölümleniyor (%70 Eğitim, %15 Doğrulama, %15 Görülmemiş Test)...")
    splitter = DatasetSplitter(seed=seed)
    split_stats = splitter.split_dataset(out_npz, output_dir)
    for sp_name, sp_info in split_stats.items():
        print(f"  * {sp_name.upper():<6}: {sp_info['count']} sekans (%{int(sp_info['ratio']*100)}) | Dağılım: {sp_info['distribution']}")

    print("\n================================================================================")
    print("  🎉 SİMÜLASYON VE VERİ BORU HATTI BAŞARIYLA TAMAMLANDI!")
    print(f"  Çıktı Dizini: {output_dir.resolve()}")
    print("================================================================================")

    return {
        "total_requests": len(raw_logs),
        "total_sequences": len(y),
        "tensor_shape": list(X.shape),
        "label_distribution": label_distribution,
        "split_stats": split_stats
    }


def main():
    parser = argparse.ArgumentParser(description="Yeni Trafik ve Saldırı Simülasyonu Giriş Betiği")
    parser.add_argument("--quick", action="store_true", help="Hızlı doğrulama koşusu (senaryo başına 4-5 sn)")
    parser.add_argument("--full", action="store_true", help="Tam üretim koşusu (senaryo başına 15 sn)")
    parser.add_argument("--duration", type=int, default=0, help="Senaryo süresi (saniye)")
    parser.add_argument("--rounds", type=int, default=1, help="Senaryo tur sayısı (default: 1)")
    parser.add_argument("--target", type=str, default="http://localhost:80", help="Hedef Nginx Gateway adresi")
    parser.add_argument("--output-dir", type=str, default=str(DATA_OUTPUT_DIR), help="Veri kümesi çıktı dizini")
    parser.add_argument("--seed", type=int, default=DEFAULT_SEED, help="Rastgelelik tohumu")
    args = parser.parse_args()

    if args.duration > 0:
        dur_override = args.duration
    elif args.quick:
        dur_override = 4
    elif args.full:
        dur_override = 0
    else:
        dur_override = 6
    asyncio.run(execute_full_simulation(
        target_url=args.target,
        output_dir=Path(args.output_dir),
        duration_override=dur_override,
        rounds=args.rounds,
        seed=args.seed
    ))


if __name__ == "__main__":
    main()
