"""
simulation/pipeline/dataset_builder.py
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
CyberHybridNet Sekans Veri Kümesi Derleyicisi (Dataset Builder):
  - Canlı sistemin öznitelik ve tensör çıkarım kodunu (agents.ml.features) DOĞRUDAN IMPORT EDER.
  - Etiketlenmiş Nginx loglarını 3 saniyelik pencerelere ve 8 adımlık sekans tensörlerine ([N, 8, 24]) dönüştürür.
  - Kayan 24 saniyelik zaman damgası tamponunu canlı BehaviorTracker ile birebir aynı şekilde besler.
  - Sınıf dengesi için grup bütünlüğünü koruyan balance_by_group() metodunu sunar.
"""
import csv
from pathlib import Path
from collections import defaultdict, deque
from typing import List, Dict, Any, Tuple, Optional
import numpy as np

from agents.config import WINDOW_SIZE_SECONDS, SEQ_LEN, NUM_FEATURES, SEQUENCE_WINDOW_SECONDS
from agents.ml.features import extract_step_features, build_temporal_sequence
from simulation.config import ATTACK_CLASSES
from simulation.pipeline.splitter import HELD_OUT_TEST_SCENARIOS


class DatasetBuilder:
    def __init__(self, window_duration: float = float(WINDOW_SIZE_SECONDS), seq_len: int = SEQ_LEN):
        self.window_duration = window_duration
        self.seq_len = seq_len
        self.rolling_horizon = float(SEQUENCE_WINDOW_SECONDS)
        self.class_names = list(ATTACK_CLASSES)
        self.class_to_idx = {name: idx for idx, name in enumerate(self.class_names)}

    def build_dataset_from_labeled_logs(
        self,
        labeled_logs: List[Dict[str, Any]],
    ) -> Tuple[np.ndarray, np.ndarray, List[str], List[str], List[str]]:
        """
        Etiketlenmiş ham log satırlarını [N, SEQ_LEN, NUM_FEATURES] tensörlerine,
        etiketlere ve grup kimliklerine dönüştürür.
        """
        if not labeled_logs:
            return (
                np.empty((0, self.seq_len, NUM_FEATURES), dtype=np.float32),
                np.empty((0,), dtype=np.int64),
                [],
                [],
                [],
            )

        sorted_logs = sorted(labeled_logs, key=lambda x: float(x.get("msec", 0.0)))
        t_min = float(sorted_logs[0]["msec"])

        windows: Dict[int, Dict[Tuple[str, str, str], List[dict]]] = defaultdict(lambda: defaultdict(list))
        entity_majority_label: Dict[Tuple[str, str, str], Dict[str, int]] = defaultdict(lambda: defaultdict(int))

        for entry in sorted_logs:
            t = float(entry["msec"])
            win_idx = int((t - t_min) // self.window_duration)
            ip = entry["client_ip"]
            sc = entry.get("scenario", "default")
            run_id = entry.get("run_id", "default")
            entity_key = (ip, sc, run_id)
            windows[win_idx][entity_key].append(entry)
            entity_majority_label[entity_key][entry["label"]] += 1

        entity_step_vectors: Dict[Tuple[str, str, str], List[np.ndarray]] = defaultdict(list)
        entity_rolling_ts: Dict[Tuple[str, str, str], deque] = defaultdict(deque)

        for win_idx in sorted(windows.keys()):
            win_data = windows[win_idx]
            win_req_total = sum(len(reqs) for reqs in win_data.values())
            win_unique_ips = len(set(k[0] for k in win_data.keys()))

            for entity_key, reqs in win_data.items():
                ts_dq = entity_rolling_ts[entity_key]
                max_t = 0.0
                for r in reqs:
                    t_val = float(r.get("msec", 0.0))
                    ts_dq.append(t_val)
                    max_t = max(max_t, t_val)
                cutoff = max_t - self.rolling_horizon
                while ts_dq and ts_dq[0] < cutoff:
                    ts_dq.popleft()

                vec = extract_step_features(
                    reqs,
                    duration=self.window_duration,
                    global_total_reqs=win_req_total,
                    global_unique_ips=win_unique_ips,
                    rolling_timestamps=list(ts_dq),
                )
                entity_step_vectors[entity_key].append(vec)

        sequences: List[np.ndarray] = []
        labels: List[int] = []
        ip_tags: List[str] = []
        scenario_tags: List[str] = []
        group_tags: List[str] = []

        for (ip, sc, run_id), step_list in entity_step_vectors.items():
            lbl_counts = entity_majority_label[(ip, sc, run_id)]
            best_label = max(lbl_counts.items(), key=lambda x: x[1])[0]
            if best_label not in self.class_to_idx:
                best_label = "NORMAL"
            class_idx = self.class_to_idx[best_label]
            group_id = f"{sc}|{run_id}|{ip}"

            n_steps = len(step_list)
            if n_steps == 1:
                seq_tensor = build_temporal_sequence(step_list, target_len=self.seq_len)
                sequences.append(seq_tensor)
                labels.append(class_idx)
                ip_tags.append(ip)
                scenario_tags.append(sc)
                group_tags.append(group_id)
                continue

            max_prefix = min(n_steps, self.seq_len)
            for k in range(2, max_prefix + 1):
                sub_steps = step_list[:k]
                seq_tensor = build_temporal_sequence(sub_steps, target_len=self.seq_len)
                sequences.append(seq_tensor)
                labels.append(class_idx)
                ip_tags.append(ip)
                scenario_tags.append(sc)
                group_tags.append(group_id)

            if n_steps > self.seq_len:
                for i in range(1, n_steps - self.seq_len + 1):
                    sub_steps = step_list[i : i + self.seq_len]
                    seq_tensor = np.array(sub_steps, dtype=np.float32)
                    sequences.append(seq_tensor)
                    labels.append(class_idx)
                    ip_tags.append(ip)
                    scenario_tags.append(sc)
                    group_tags.append(group_id)

        X = np.array(sequences, dtype=np.float32)
        y = np.array(labels, dtype=np.int64)
        return X, y, ip_tags, scenario_tags, group_tags

    def balance_by_group(
        self,
        X: np.ndarray,
        y: np.ndarray,
        ip_tags: List[str],
        scenario_tags: List[str],
        group_tags: List[str],
        max_ratio_vs_median: float = 1.35,
        seed: int = 42,
    ) -> Tuple[np.ndarray, np.ndarray, List[str], List[str], List[str]]:
        """
        Grup bütünlüğünü bozmadan (hiçbir grubu bölmeden ve yapay veri üretmeden)
        aşırı baskın sınıfları (ör. arka plan NORMAL trafiği) saldırı sınıflarının
        medyan sekans sayısına orantılı bir üst sınıra dengeler.
        Hold-Out test senaryolarına asla dokunmaz.
        """
        if len(y) == 0:
            return X, y, ip_tags, scenario_tags, group_tags

        attack_indices = [
            self.class_to_idx[c]
            for c in ("L7_DOS", "BRUTE_FORCE", "WEB_SCAN", "C2_EXFIL")
            if c in self.class_to_idx
        ]
        attack_counts = [int(np.sum(y == idx)) for idx in attack_indices if int(np.sum(y == idx)) > 0]
        if not attack_counts:
            return X, y, ip_tags, scenario_tags, group_tags

        median_attack = float(np.median(attack_counts))
        cap = max(1, int(round(median_attack * max_ratio_vs_median)))

        rng = np.random.default_rng(seed)
        keep_indices: List[int] = []

        for cls_idx in range(len(self.class_names)):
            cls_pos = [i for i, val in enumerate(y) if int(val) == cls_idx]
            if len(cls_pos) <= cap:
                keep_indices.extend(cls_pos)
                continue

            # Hold-out saldırı senaryo grupları her zaman korunur (arka plan NORMAL hariç)
            holdout_pos = [
                i for i in cls_pos
                if scenario_tags[i] in HELD_OUT_TEST_SCENARIOS and int(y[i]) not in (0, 1)
            ]
            other_pos = [
                i for i in cls_pos
                if not (scenario_tags[i] in HELD_OUT_TEST_SCENARIOS and int(y[i]) not in (0, 1))
            ]

            grp_to_pos: Dict[str, List[int]] = defaultdict(list)
            for i in other_pos:
                grp_to_pos[group_tags[i]].append(i)

            # NORMAL sınıfında saf normal_ecommerce oturumlarına öncelik ver
            primary_grps = sorted(g for g in grp_to_pos if g.startswith("normal_ecommerce|"))
            bg_grps = sorted(g for g in grp_to_pos if not g.startswith("normal_ecommerce|"))
            rng.shuffle(primary_grps)
            rng.shuffle(bg_grps)
            ordered_grps = primary_grps + bg_grps

            selected_pos = list(holdout_pos)
            for g in ordered_grps:
                g_pos = grp_to_pos[g]
                if len(selected_pos) >= cap and len(selected_pos) > len(holdout_pos):
                    break
                selected_pos.extend(g_pos)

            keep_indices.extend(selected_pos)

        keep_indices.sort()
        idx_arr = np.array(keep_indices, dtype=np.int64)
        return (
            X[idx_arr],
            y[idx_arr],
            [ip_tags[i] for i in keep_indices],
            [scenario_tags[i] for i in keep_indices],
            [group_tags[i] for i in keep_indices],
        )

    def save_dataset(
        self,
        X: np.ndarray,
        y: np.ndarray,
        ip_tags: List[str],
        scenario_tags: List[str],
        output_npz_path: Path | str,
        output_csv_path: Optional[Path | str] = None,
        group_tags: Optional[List[str]] = None,
    ) -> Dict[str, Any]:
        """Veri kümesini .npz ve özet .csv formatında kaydeder."""
        out_npz = Path(output_npz_path)
        out_npz.parent.mkdir(parents=True, exist_ok=True)
        resolved_groups = group_tags if group_tags is not None else [f"{sc}|{ip}" for sc, ip in zip(scenario_tags, ip_tags)]

        np.savez_compressed(
            out_npz,
            X=X,
            y=y,
            ip_labels=np.array(ip_tags),
            scenario_ids=np.array(scenario_tags),
            group_ids=np.array(resolved_groups),
            class_names=np.array(self.class_names),
        )

        class_distribution = {name: int(np.sum(y == idx)) for idx, name in enumerate(self.class_names)}

        if output_csv_path:
            out_csv = Path(output_csv_path)
            out_csv.parent.mkdir(parents=True, exist_ok=True)
            with open(out_csv, "w", newline="", encoding="utf-8") as f:
                writer = csv.writer(f)
                writer.writerow(["class_index", "class_name", "sequence_count", "percentage"])
                total_samples = len(y) if len(y) > 0 else 1
                for idx, name in enumerate(self.class_names):
                    count = class_distribution[name]
                    pct = round((count / total_samples) * 100, 2)
                    writer.writerow([idx, name, count, f"{pct}%"])

        return {
            "total_sequences": len(y),
            "tensor_shape": list(X.shape),
            "class_distribution": class_distribution,
            "npz_path": str(out_npz),
            "csv_path": str(output_csv_path) if output_csv_path else "",
        }
