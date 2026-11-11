"""
simulation/v2/pipeline/dataset_builder.py
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
CyberHybridNet Sekans Veri Kümesi Derleyicisi (Dataset Builder):
  - Canlı sistemin öznitelik ve tensör çıkarım kodunu (agents.ml.features) DOĞRUDAN IMPORT EDER.
  - Etiketlenmiş Nginx loglarını 3 saniyelik pencerelere ve 8 adımlık sekans tensörlerine ([N, 8, 24]) dönüştürür.
  - Sıkıştırılmış .npz veri dosyası ve özet .csv tablosu üretir.
"""
import csv
from pathlib import Path
from collections import defaultdict, deque
from typing import List, Dict, Any, Tuple, Optional
import numpy as np

from agents.config import WINDOW_SIZE_SECONDS, SEQ_LEN, NUM_FEATURES
from agents.ml import CLASS_NAMES
from agents.ml.features import extract_step_features, build_temporal_sequence


class DatasetBuilder:
    def __init__(self, window_duration: float = float(WINDOW_SIZE_SECONDS), seq_len: int = SEQ_LEN):
        self.window_duration = window_duration
        self.seq_len = seq_len
        self.class_to_idx = {name: idx for idx, name in enumerate(CLASS_NAMES)}

    def build_dataset_from_labeled_logs(
        self,
        labeled_logs: List[Dict[str, Any]]
    ) -> Tuple[np.ndarray, np.ndarray, List[str], List[str]]:
        """
        Etiketlenmiş ham log satırlarını [N, SEQ_LEN, NUM_FEATURES] tensörlerine ve [N] etiketlerine dönüştürür.
        """
        if not labeled_logs:
            return (
                np.empty((0, self.seq_len, NUM_FEATURES), dtype=np.float32),
                np.empty((0,), dtype=np.int64),
                [],
                []
            )

        # Logları zaman damgasına göre sırala
        sorted_logs = sorted(labeled_logs, key=lambda x: float(x.get("msec", 0.0)))
        t_min = float(sorted_logs[0]["msec"])
        t_max = float(sorted_logs[-1]["msec"])

        # Toplam istek ve tekil IP
        all_unique_ips = len(set(x["client_ip"] for x in sorted_logs))
        total_req_count = len(sorted_logs)

        # 3 saniyelik zaman pencerelerine böl: window_idx -> (ip, scenario) -> list of requests
        windows: Dict[int, Dict[Tuple[str, str], List[dict]]] = defaultdict(lambda: defaultdict(list))
        entity_majority_label: Dict[Tuple[str, str], Dict[str, int]] = defaultdict(lambda: defaultdict(int))

        for entry in sorted_logs:
            t = float(entry["msec"])
            win_idx = int((t - t_min) // self.window_duration)
            ip = entry["client_ip"]
            sc = entry.get("scenario", "default")
            entity_key = (ip, sc)
            windows[win_idx][entity_key].append(entry)
            entity_majority_label[entity_key][entry["label"]] += 1

        # (ip, scenario) başına ardışık adımların öznitelik vektörlerini çıkar
        entity_step_vectors: Dict[Tuple[str, str], List[np.ndarray]] = defaultdict(list)
        all_win_indices = sorted(windows.keys())

        for win_idx in all_win_indices:
            win_data = windows[win_idx]
            win_req_total = sum(len(reqs) for reqs in win_data.values())
            win_unique_ips = len(set(k[0] for k in win_data.keys()))

            for entity_key, reqs in win_data.items():
                vec = extract_step_features(
                    reqs,
                    duration=self.window_duration,
                    global_total_reqs=win_req_total,
                    global_unique_ips=win_unique_ips
                )
                entity_step_vectors[entity_key].append(vec)

        # 8 adımlık kayan sekansları (sliding sequence tensors) oluştur
        sequences: List[np.ndarray] = []
        labels: List[int] = []
        ip_tags: List[str] = []
        scenario_tags: List[str] = []

        for (ip, sc), step_list in entity_step_vectors.items():
            lbl_counts = entity_majority_label[(ip, sc)]
            best_label = max(lbl_counts.items(), key=lambda x: x[1])[0]
            if best_label not in self.class_to_idx:
                best_label = "NORMAL"
            class_idx = self.class_to_idx[best_label]

            n_steps = len(step_list)
            # 1. Erken ve gelişen saldırı aşamalarını yakala (progressive sequence prefixes)
            # Her aktif IP için en az 2 adımdan itibaren sekans tensörleri üretilir
            max_prefix = min(n_steps, self.seq_len)
            for k in range(2, max_prefix + 1):
                sub_steps = step_list[:k]
                seq_tensor = build_temporal_sequence(sub_steps, target_len=self.seq_len)
                sequences.append(seq_tensor)
                labels.append(class_idx)
                ip_tags.append(ip)
                scenario_tags.append(sc)

            # 2. Eğer sekans 8 adımdan uzunsa kayan pencerelerle (sliding window, stride=1) devam et
            if n_steps > self.seq_len:
                for i in range(1, n_steps - self.seq_len + 1):
                    sub_steps = step_list[i : i + self.seq_len]
                    seq_tensor = np.array(sub_steps, dtype=np.float32)
                    sequences.append(seq_tensor)
                    labels.append(class_idx)
                    ip_tags.append(ip)
                    scenario_tags.append(sc)
            elif n_steps == 1:
                seq_tensor = build_temporal_sequence(step_list, target_len=self.seq_len)
                sequences.append(seq_tensor)
                labels.append(class_idx)
                ip_tags.append(ip)
                scenario_tags.append(sc)

        X = np.array(sequences, dtype=np.float32)
        y = np.array(labels, dtype=np.int64)

        return X, y, ip_tags, scenario_tags

    def save_dataset(
        self,
        X: np.ndarray,
        y: np.ndarray,
        ip_tags: List[str],
        scenario_tags: List[str],
        output_npz_path: Path | str,
        output_csv_path: Optional[Path | str] = None
    ) -> Dict[str, Any]:
        """Veri kümesini .npz ve özet .csv formatında kaydeder."""
        out_npz = Path(output_npz_path)
        out_npz.parent.mkdir(parents=True, exist_ok=True)

        np.savez_compressed(
            out_npz,
            X=X,
            y=y,
            ip_labels=np.array(ip_tags),
            scenario_ids=np.array(scenario_tags),
            class_names=CLASS_NAMES
        )

        class_distribution = {name: int(np.sum(y == idx)) for idx, name in enumerate(CLASS_NAMES)}

        if output_csv_path:
            out_csv = Path(output_csv_path)
            out_csv.parent.mkdir(parents=True, exist_ok=True)
            with open(out_csv, "w", newline="", encoding="utf-8") as f:
                writer = csv.writer(f)
                writer.writerow(["class_index", "class_name", "sequence_count", "percentage"])
                total_samples = len(y) if len(y) > 0 else 1
                for idx, name in enumerate(CLASS_NAMES):
                    count = class_distribution[name]
                    pct = round((count / total_samples) * 100, 2)
                    writer.writerow([idx, name, count, f"{pct}%"])

        return {
            "total_sequences": len(y),
            "tensor_shape": list(X.shape),
            "class_distribution": class_distribution,
            "npz_path": str(out_npz),
            "csv_path": str(output_csv_path) if output_csv_path else ""
        }
