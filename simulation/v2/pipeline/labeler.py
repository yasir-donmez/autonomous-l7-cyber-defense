"""
simulation/v2/pipeline/labeler.py
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
İstemci Merkezli Zemin Gerçeği Etiketleyicisi (Ground-Truth Labeler):
  - doc/TRAFIK_TASARIMI.md Bölüm 5.1 uyarınca karışık trafikteki etiket belirsizliğini
    IP ve zaman penceresi eşleştirmesi ile kesin olarak çözer.
  - Aynı anda sunucuya gelen meşru ve saldırgan istekler IP bazında doğru sınıfa atanır.
"""
from typing import List, Dict, Any, Tuple
from simulation.v2.pipeline.manifest import ScenarioManifestRecord


class GroundTruthLabeler:
    @staticmethod
    def extract_client_ip(log_entry: Dict[str, Any]) -> str:
        """Nginx erişim logundan gerçek istemci IP'sini çıkarır."""
        xff = log_entry.get("x_forwarded_for") or log_entry.get("http_x_forwarded_for")
        if xff and xff != "-" and str(xff).strip():
            return str(xff).split(",")[0].strip()
        return str(log_entry.get("remote_addr", "unknown")).strip()

    @staticmethod
    def label_log_entries(
        logs: List[Dict[str, Any]],
        manifests: List[ScenarioManifestRecord]
    ) -> List[Dict[str, Any]]:
        """
        Her log satırına zemin gerçeği etiketini (ground_truth_label) ekler.
        """
        labeled_logs = []
        for entry in logs:
            entry_ip = GroundTruthLabeler.extract_client_ip(entry)
            try:
                t = float(entry.get("msec", 0.0))
            except (ValueError, TypeError):
                continue

            matched_label = "NORMAL"
            matched_scenario = "baseline"

            for record in manifests:
                if record.start_time <= t <= record.end_time:
                    # Saldırgan IP havuzunda mı?
                    if entry_ip in record.attacker_ips:
                        matched_label = record.category
                        matched_scenario = record.scenario_name
                        break
                    # Meşru müşteri havuzunda mı?
                    elif entry_ip in record.benign_ips:
                        matched_label = record.category if record.category == "FLASH_CROWD" else "NORMAL"
                        matched_scenario = record.scenario_name
                        break

            enriched_entry = dict(entry)
            enriched_entry["client_ip"] = entry_ip
            enriched_entry["label"] = matched_label
            enriched_entry["scenario"] = matched_scenario
            labeled_logs.append(enriched_entry)

        return labeled_logs
