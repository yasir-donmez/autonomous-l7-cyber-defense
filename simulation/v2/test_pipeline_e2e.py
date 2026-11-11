"""
simulation/v2/test_pipeline_e2e.py
Uçtan Uca Veri Hattı Testi:
  Log Temizle -> Senaryoları Koş -> Log Topla -> Etiketle -> Tensör Üret -> .npz/.csv Kaydet
"""
import time
import asyncio
from pathlib import Path
import numpy as np

from simulation.v2.scenario_runner import ScenarioRunner
from simulation.v2.pipeline.manifest import ManifestManager, ScenarioManifestRecord
from simulation.v2.pipeline.log_collector import LogCollector
from simulation.v2.pipeline.labeler import GroundTruthLabeler
from simulation.v2.pipeline.dataset_builder import DatasetBuilder


async def main():
    print("--- Veri Hattı Testi Başlatılıyor ---")
    collector = LogCollector()
    collector.clear_nginx_log()
    print("1. Nginx log dosyası sıfırlandı.")

    manifest_mgr = ManifestManager()
    manifest_mgr.clear()
    runner = ScenarioRunner("http://localhost:80")

    # 1. Normal Senaryo (6s)
    t0 = time.time()
    res_norm = await runner.run("simulation/v2/scenarios/normal_baseline.yaml", concurrent_normal_traffic=False)
    t1 = time.time()
    manifest_mgr.add_record(ScenarioManifestRecord(
        run_id="run-norm-1",
        scenario_name="normal_baseline",
        category="NORMAL",
        start_time=t0,
        end_time=t1,
        duration_seconds=t1 - t0,
        benign_ips=["198.51.100.10", "198.51.100.11", "198.51.100.12", "198.51.100.13", "198.51.100.14"],
        stats=res_norm["attack_stats"]
    ))
    print(f"2. Normal senaryo tamamlandı ({res_norm['attack_stats']['total_sent']} istek).")

    # 2. DoS Senaryosu (6s) + Eşzamanlı Normal Trafik
    t0 = time.time()
    res_dos = await runner.run("simulation/v2/scenarios/dos_pulsating.yaml", concurrent_normal_traffic=True)
    t1 = time.time()
    manifest_mgr.add_record(ScenarioManifestRecord(
        run_id="run-dos-1",
        scenario_name="dos_pulsating_wave",
        category="DOS",
        start_time=t0,
        end_time=t1,
        duration_seconds=t1 - t0,
        attacker_ips=["203.0.113.88"],
        benign_ips=["198.51.100.10", "198.51.100.11", "198.51.100.12", "198.51.100.13"],
        stats=res_dos["attack_stats"]
    ))
    print(f"3. DoS senaryosu tamamlandı ({res_dos['attack_stats']['total_sent']} istek).")

    # 3. Brute-Force Senaryosu (6s) + Eşzamanlı Normal Trafik
    t0 = time.time()
    res_bf = await runner.run("simulation/v2/scenarios/bruteforce_sqli.yaml", concurrent_normal_traffic=True)
    t1 = time.time()
    manifest_mgr.add_record(ScenarioManifestRecord(
        run_id="run-bf-1",
        scenario_name="bruteforce_sqli_bypass",
        category="BRUTEFORCE",
        start_time=t0,
        end_time=t1,
        duration_seconds=t1 - t0,
        attacker_ips=["198.51.100.22"],
        benign_ips=["198.51.100.10", "198.51.100.11", "198.51.100.12"],
        stats=res_bf["attack_stats"]
    ))
    print(f"4. Brute-Force senaryosu tamamlandı ({res_bf['attack_stats']['total_sent']} istek).")

    # 4. Logları Oku
    raw_logs = collector.read_all_logs()
    print(f"5. Nginx'ten toplam {len(raw_logs)} adet JSON log satırı toplandı.")
    assert len(raw_logs) > 50, "En az 50 log satırı toplanmış olmalı!"

    # 5. Zemin Gerçeği Etiketleme
    labeled_logs = GroundTruthLabeler.label_log_entries(raw_logs, manifest_mgr.records)
    label_counts = {}
    for entry in labeled_logs:
        lbl = entry["label"]
        label_counts[lbl] = label_counts.get(lbl, 0) + 1
    print(f"6. Etiketleme Tamamlandı: {label_counts}")
    assert "DOS" in label_counts and "BRUTEFORCE" in label_counts and "NORMAL" in label_counts

    # 6. Sekans Tensörü Üretimi (Canlı Kodla!)
    builder = DatasetBuilder()
    X, y, ips, scenarios = builder.build_dataset_from_labeled_logs(labeled_logs)
    print(f"7. Tensörler Üretildi: X.shape = {X.shape}, y.shape = {y.shape}")
    assert len(X.shape) == 3 and X.shape[1] == 8 and X.shape[2] == 24, f"Beklenen [N, 8, 24], alınan: {X.shape}"

    # 7. Dosyalara Kaydet
    out_dir = Path("simulation/v2/output_test")
    summary = builder.save_dataset(
        X, y, ips, scenarios,
        output_npz_path=out_dir / "test_sequences.npz",
        output_csv_path=out_dir / "test_summary.csv"
    )
    print(f"8. Başarıyla Kaydedildi: {summary}")
    print("--- [BAŞARILI]: Veri Hattı Baştan Sona Kusursuz Çalıştı! ---")


if __name__ == "__main__":
    asyncio.run(main())
