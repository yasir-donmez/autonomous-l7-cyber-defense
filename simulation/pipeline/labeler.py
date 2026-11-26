"""
simulation/pipeline/labeler.py
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
İstemci Merkezli Zemin Gerçeği Etiketleyicisi (Ground-Truth Labeler):
  - Karışık trafikteki etiket belirsizliğini IP ve zaman penceresi eşleştirmesi ile çözer.
  - Aynı anda sunucuya gelen meşru ve saldırgan istekler IP bazında doğru sınıfa ve run_id'ye atanır.
"""
from typing import List, Dict, Any
from simulation.pipeline.manifest import ScenarioManifestRecord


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
        manifests: List[ScenarioManifestRecord],
    ) -> List[Dict[str, Any]]:
        """
        Her log satırına zemin gerçeği etiketini (label), senaryo adını (scenario) ve
        koşum kimliğini (run_id) ekler.
        """
        labeled_logs: List[Dict[str, Any]] = []
        for entry in logs:
            entry_ip = GroundTruthLabeler.extract_client_ip(entry)
            try:
                t = float(entry.get("msec", 0.0))
            except (ValueError, TypeError):
                continue

            matched = False
            matched_label = ""
            matched_scenario = ""
            matched_run_id = ""

            for record in manifests:
                if record.start_time <= t <= record.end_time:
                    if entry_ip in record.attacker_ips:
                        matched_label = record.category
                        matched_scenario = record.scenario_name
                        matched_run_id = record.run_id
                        matched = True
                        break
                    if entry_ip in record.benign_ips:
                        if record.category == "FLASH_CROWD":
                            matched_label = "FLASH_CROWD"
                            matched_scenario = record.scenario_name
                        elif record.category == "NORMAL":
                            matched_label = "NORMAL"
                            matched_scenario = record.scenario_name
                        else:
                            matched_label = "NORMAL"
                            matched_scenario = "normal_background"
                        matched_run_id = record.run_id
                        matched = True
                        break

            if not matched:
                continue

            enriched_entry = dict(entry)
            enriched_entry["client_ip"] = entry_ip
            enriched_entry["label"] = matched_label
            enriched_entry["scenario"] = matched_scenario
            enriched_entry["run_id"] = matched_run_id
            labeled_logs.append(enriched_entry)

        return labeled_logs
