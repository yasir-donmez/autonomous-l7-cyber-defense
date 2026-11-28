"""
simulation/run_simulation.py
~~~~~~~~~~~~~~~~~~~~~~~~~~~~
Tek Komutla Tam Trafik Simülasyonu ve Dengeli, Sızıntısız Veri Boru Hattı:
  - doc/TRAFIK_VE_SALDIRI_KURGUSU.md belgesine tam uyumlu çalışır.
  - Nginx loglarını ve manifestoyu sıfırlar.
  - 13 senaryoyu eşzamanlı meşru arka plan trafiğiyle koşturur (tüm BENIGN_IP_POOL manifestoya yazılır).
  - Tek kaynaklı DoS gibi senaryolarda metadata.repeat_runs / repeat_ips ayarlarını uygular.
  - Grup bütünlüklü dengeleme (balance_by_group) ve sızıntısız Stratified Group Split yapar.

Kullanım:
  python -m simulation.run_simulation --quick
  python -m simulation.run_simulation --full --rounds 1 --target http://nginx-gateway:80
"""
import time
import yaml
import argparse
import asyncio
from pathlib import Path
from typing import Dict, Any, List

from simulation.config import (
    ATTACK_CLASSES,
    BENIGN_IP_POOL,
    SCENARIOS_DIR,
    MANIFEST_DIR,
    DATA_OUTPUT_DIR,
    DEFAULT_SEED,
)
from simulation.validator import validate_all_scenarios
from simulation.scenario_runner import ScenarioRunner
from simulation.pipeline.manifest import ManifestManager, ScenarioManifestRecord
from simulation.pipeline.log_collector import LogCollector
from simulation.pipeline.labeler import GroundTruthLabeler
from simulation.pipeline.dataset_builder import DatasetBuilder
from simulation.pipeline.splitter import DatasetSplitter
from simulation.schema import ScenarioConfig


async def execute_full_simulation(
    target_url: str = "http://localhost:80",
    scenarios_dir: Path = SCENARIOS_DIR,
    output_dir: Path = DATA_OUTPUT_DIR,
    duration_override: int = 0,
    rounds: int = 1,
    seed: int = DEFAULT_SEED,
    balance_classes: bool = True,
) -> Dict[str, Any]:
    print("================================================================================")
    print("  SİBER SALDIRI VE TRAFİK SİMÜLASYONU BORU HATTI")
    print(f"  Hedef: {target_url} | Tohum: {seed} | Turlar: {rounds} | Dengeleme: {balance_classes}")
    print("================================================================================\n")

    print("[1/6] Senaryo Dosyaları Doğrulanıyor...")
    invalid_count = validate_all_scenarios(scenarios_dir)
    if invalid_count > 0:
        raise ValueError(f"HATA: {invalid_count} adet geçersiz senaryo dosyası tespit edildi!")
    print("  [✓] Tüm senaryolar şemaya uygun ve geçerli.\n")

    print("[2/6] Altyapı ve Nginx Logları Hazırlanıyor...")
    collector = LogCollector()
    collector.clear_nginx_log()
    manifest_mgr = ManifestManager(MANIFEST_DIR / "scenario_manifest.json")
    manifest_mgr.clear()
    print("  [✓] Nginx log dosyası ve manifesto sıfırlandı.\n")

    print("[3/6] Simülasyon Senaryoları Koşturuluyor...")
    yaml_files = sorted(list(scenarios_dir.glob("*.yaml")) + list(scenarios_dir.glob("*.yml")))
    runner = ScenarioRunner(target_url=target_url)

    total_requests_generated = 0
    run_seq_counter = 0

    for r_idx in range(1, rounds + 1):
        if rounds > 1:
            print(f"\n  >>> TUR {r_idx}/{rounds} BAŞLATILIYOR <<<")

        for y_file in yaml_files:
            with open(y_file, "r", encoding="utf-8") as f:
                y_data = yaml.safe_load(f)

            if duration_override > 0:
                y_data["duration_seconds"] = max(3, duration_override)
            base_cfg = ScenarioConfig(**y_data)
            repeat_runs = max(1, int(base_cfg.metadata.get("repeat_runs", 1)))
            repeat_ips = list(base_cfg.metadata.get("repeat_ips", []))

            for rep_idx in range(repeat_runs):
                run_seq_counter += 1
                sc_cfg = base_cfg.model_copy(deep=True)
                sc_cfg.seed = base_cfg.seed + (r_idx - 1) * 100 + rep_idx
                if repeat_ips and rep_idx < len(repeat_ips) and sc_cfg.client.ip_mode == "single":
                    sc_cfg.client.ip_pool = [repeat_ips[rep_idx]]

                if sc_cfg.category in {"NORMAL", "FLASH_CROWD"}:
                    attacker_ips: List[str] = []
                    benign_ips = list(sc_cfg.client.ip_pool) if sc_cfg.client.ip_pool else list(BENIGN_IP_POOL)
                else:
                    attacker_ips = list(sc_cfg.client.ip_pool) if sc_cfg.client.ip_pool else ["203.0.113.10"]
                    benign_ips = list(BENIGN_IP_POOL)

                is_concurrent = sc_cfg.category not in {"NORMAL", "FLASH_CROWD"}
                rep_suffix = f"#{rep_idx + 1}" if repeat_runs > 1 else ""
                print(
                    f"  ({run_seq_counter:02d}) {(sc_cfg.name + rep_suffix):<34} "
                    f"(Sınıf: {sc_cfg.category:<12} | Araç: {sc_cfg.driver.type:<12}) ...",
                    end=" ",
                    flush=True,
                )

                t_start = time.time()
                res = await runner.run(sc_cfg, concurrent_normal_traffic=is_concurrent, normal_concurrency=6)
                t_end = time.time()

                atk_stats = res.get("attack_stats", {})
                real_source_ip = atk_stats.get("source_ip")
                if real_source_ip and real_source_ip not in attacker_ips:
                    attacker_ips.append(real_source_ip)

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
                    seed=sc_cfg.seed,
                )
                manifest_mgr.add_record(manifest_record)
                print(
                    f"[TAMAMLANDI] ({t_end - t_start:.1f}s | {atk_stats.get('total_sent', 0)} saldırı, "
                    f"{norm_stats.get('total_sent', 0)} normal istek)"
                )

    print(f"\n  [✓] Tüm senaryolar tamamlandı. Toplam üretilen HTTP istek sayısı: {total_requests_generated}\n")

    print("[4/6] Nginx Logları Toplanıyor ve Zemin Gerçeği ile Etiketleniyor...")
    raw_logs = collector.read_all_logs()
    print(f"  * Nginx'ten toplanan ham JSON log satırı: {len(raw_logs)}")

    labeled_logs = GroundTruthLabeler.label_log_entries(raw_logs, manifest_mgr.records)
    label_distribution: Dict[str, int] = {}
    for item in labeled_logs:
        lbl = item["label"]
        label_distribution[lbl] = label_distribution.get(lbl, 0) + 1
    print(f"  * İstemci merkezli log dağılımı: {label_distribution}\n")

    print("[5/6] 24-Boyutlu Öznitelik ve [N, 8, 24] Sekans Tensörleri Üretiliyor...")
    builder = DatasetBuilder()
    X, y, ip_tags, scenario_tags, group_tags = builder.build_dataset_from_labeled_logs(labeled_logs)
    raw_seq_dist = {name: sum(1 for v in y if int(v) == idx) for idx, name in enumerate(ATTACK_CLASSES)}
    print(f"  * Ham Sekans Dağılımı ({len(y)}): {raw_seq_dist}")

    if balance_classes:
        X, y, ip_tags, scenario_tags, group_tags = builder.balance_by_group(
            X, y, ip_tags, scenario_tags, group_tags, max_ratio_vs_median=1.35, seed=seed
        )
        bal_seq_dist = {name: sum(1 for v in y if int(v) == idx) for idx, name in enumerate(ATTACK_CLASSES)}
        print(f"  * Dengeli Sekans Dağılımı ({len(y)}): {bal_seq_dist}")

    out_npz = output_dir / "cyber_traffic_sequences.npz"
    out_csv = output_dir / "cyber_traffic_summary.csv"
    builder.save_dataset(X, y, ip_tags, scenario_tags, out_npz, out_csv, group_tags=group_tags)
    print(f"  [✓] Ana veri kümesi kaydedildi: {out_npz.name}\n")

    print("[6/6] Veri Kümeleri Grup Bütünlüğüyle Bölümleniyor (%70 Eğitim, %15 Doğrulama, %15 Test)...")
    splitter = DatasetSplitter(seed=seed)
    split_stats = splitter.split_dataset(out_npz, output_dir)
    for sp_name, sp_info in split_stats.items():
        if isinstance(sp_info, dict):
            print(
                f"  * {sp_name.upper():<6}: {sp_info['count']} sekans (%{int(sp_info['ratio']*100)}) | "
                f"Grup: {sp_info['unique_groups']} | Dağılım: {sp_info['distribution']}"
            )
    print(f"  * Sıfır Grup Sızıntısı (Zero Leakage): {split_stats.get('zero_group_leakage')}\n")

    print("================================================================================")
    print("  SİMÜLASYON VE VERİ BORU HATTI BAŞARIYLA TAMAMLANDI!")
    print(f"  Çıktı Dizini: {output_dir.resolve()}")
    print("================================================================================")

    return {
        "total_requests": len(raw_logs),
        "total_sequences": len(y),
        "tensor_shape": list(X.shape),
        "label_distribution": label_distribution,
        "split_stats": split_stats,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Trafik ve Saldırı Simülasyonu Giriş Betiği")
    parser.add_argument("--quick", action="store_true", help="Hızlı doğrulama koşusu (senaryo başına 4 sn)")
    parser.add_argument("--full", action="store_true", help="Tam üretim koşusu (senaryo başına 24 sn)")
    parser.add_argument("--duration", type=int, default=0, help="Senaryo süresi (saniye)")
    parser.add_argument("--rounds", type=int, default=1, help="Senaryo tur sayısı (default: 1)")
    parser.add_argument("--target", type=str, default="http://localhost:80", help="Hedef Nginx Gateway adresi")
    parser.add_argument("--output-dir", type=str, default=str(DATA_OUTPUT_DIR), help="Veri kümesi çıktı dizini")
    parser.add_argument("--seed", type=int, default=DEFAULT_SEED, help="Rastgelelik tohumu")
    parser.add_argument("--no-balance", action="store_true", help="Sınıf grup dengelemesini devre dışı bırak")
    args = parser.parse_args()

    if args.duration > 0:
        dur_override = args.duration
    elif args.quick:
        dur_override = 4
    elif args.full:
        dur_override = 0
    else:
        dur_override = 6

    asyncio.run(
        execute_full_simulation(
            target_url=args.target,
            output_dir=Path(args.output_dir),
            duration_override=dur_override,
            rounds=args.rounds,
            seed=args.seed,
            balance_classes=not args.no_balance,
        )
    )


if __name__ == "__main__":
    main()
