"""
simulation/pipeline/splitter.py
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
Sızıntısız Eğitim, Doğrulama ve Test Bölümleyici (Stratified Group Splitter):
  - Katman 1: Görülmemiş araç ve varyant senaryoları (%100 Hold-Out) doğrudan test.npz'ye ayırır.
  - Katman 2: Kalan veriyi (scenario|run_id|ip) grupları bölünmeden %70 Eğitim / %15 Doğrulama / %15 Test
    olarak dağıtır. Böylece aynı oturumdaki örtüşen pencereler asla kümeler arasına sızmaz.
"""
from collections import defaultdict
from pathlib import Path
from typing import Dict, Any, List
import numpy as np

from simulation.config import ATTACK_CLASSES

# Test kümesine özel görülmemiş araç ve teknik senaryoları
HELD_OUT_TEST_SCENARIOS = {
    "dos_slowloris_slowhttptest",
    "bruteforce_password_spray",
    "scan_sqli_sqlmap",
    "c2_stealth_exfil",
}


class DatasetSplitter:
    def __init__(self, train_ratio: float = 0.70, val_ratio: float = 0.15, test_ratio: float = 0.15, seed: int = 42):
        self.train_ratio = train_ratio
        self.val_ratio = val_ratio
        self.test_ratio = test_ratio
        self.seed = seed

    def split_dataset(
        self,
        npz_file: Path | str,
        output_dir: Path | str,
    ) -> Dict[str, Any]:
        """
        Ana .npz veri kümesini grup sızıntısı olmadan train.npz, val.npz ve test.npz olarak böler.
        """
        data = np.load(npz_file)
        X = data["X"]
        y = data["y"]
        ips = data["ip_labels"]
        scenarios = data["scenario_ids"]
        groups = data["group_ids"] if "group_ids" in data.files else np.array(
            [f"{sc}|{ip}" for sc, ip in zip(scenarios, ips)]
        )
        class_names = list(data["class_names"]) if "class_names" in data.files else list(ATTACK_CLASSES)

        n_samples = len(y)
        if n_samples == 0:
            raise ValueError("Bölünecek veri kümesinde hiç sekans bulunmuyor!")

        out_path = Path(output_dir)
        out_path.mkdir(parents=True, exist_ok=True)

        train_indices: List[int] = []
        val_indices: List[int] = []
        test_indices: List[int] = []

        # 1. Katman: Hold-out senaryoları doğrudan test kümesine ayır
        standard_groups_by_class: Dict[int, Dict[str, List[int]]] = {
            idx: defaultdict(list) for idx in range(len(class_names))
        }
        held_out_classes = set()

        for i in range(n_samples):
            sc_name = str(scenarios[i])
            cls_idx = int(y[i])
            grp_id = str(groups[i])
            if sc_name in HELD_OUT_TEST_SCENARIOS and cls_idx not in {0, 1}:
                test_indices.append(i)
                held_out_classes.add(cls_idx)
            else:
                standard_groups_by_class[cls_idx][grp_id].append(i)

        # 2. Katman: Kalan veriyi sınıf bazında grup bütünlüğünü koruyarak böl
        for cls_idx, grp_map in standard_groups_by_class.items():
            if not grp_map:
                continue
            grp_keys = sorted(grp_map.keys())
            rng = np.random.default_rng(self.seed + cls_idx)
            perm = rng.permutation(len(grp_keys))
            shuffled_keys = [grp_keys[p] for p in perm]
            n_g = len(shuffled_keys)

            if n_g == 1:
                train_keys, val_keys, test_keys = shuffled_keys, [], []
            elif n_g == 2:
                train_keys = shuffled_keys[:1]
                if cls_idx in held_out_classes:
                    val_keys, test_keys = shuffled_keys[1:], []
                else:
                    val_keys, test_keys = [], shuffled_keys[1:]
            else:
                n_val = max(1, int(round(n_g * self.val_ratio)))
                n_test = 0 if cls_idx in held_out_classes else max(1, int(round(n_g * self.test_ratio)))
                if n_val + n_test >= n_g:
                    n_test = 0 if cls_idx in held_out_classes else 1
                    n_val = max(1, n_g - 1 - n_test)
                n_train = n_g - n_val - n_test

                train_keys = shuffled_keys[:n_train]
                val_keys = shuffled_keys[n_train : n_train + n_val]
                test_keys = shuffled_keys[n_train + n_val :]

            for k in train_keys:
                train_indices.extend(grp_map[k])
            for k in val_keys:
                val_indices.extend(grp_map[k])
            for k in test_keys:
                test_indices.extend(grp_map[k])

        train_idx = np.array(sorted(train_indices), dtype=np.int64)
        val_idx = np.array(sorted(val_indices), dtype=np.int64)
        test_idx = np.array(sorted(test_indices), dtype=np.int64)

        train_groups = set(str(groups[i]) for i in train_idx)
        val_groups = set(str(groups[i]) for i in val_idx)
        test_groups = set(str(groups[i]) for i in test_idx)
        zero_leakage = (
            train_groups.isdisjoint(val_groups)
            and train_groups.isdisjoint(test_groups)
            and val_groups.isdisjoint(test_groups)
        )
        if not zero_leakage:
            raise AssertionError("Veri bölmede grup sızıntısı tespit edildi!")

        splits = {
            "train": train_idx,
            "val": val_idx,
            "test": test_idx,
        }

        stats: Dict[str, Any] = {}
        for split_name, idx_arr in splits.items():
            s_X = X[idx_arr] if len(idx_arr) > 0 else np.empty((0,) + X.shape[1:], dtype=X.dtype)
            s_y = y[idx_arr] if len(idx_arr) > 0 else np.empty((0,), dtype=y.dtype)
            s_ips = ips[idx_arr] if len(idx_arr) > 0 else np.empty((0,), dtype=ips.dtype)
            s_sc = scenarios[idx_arr] if len(idx_arr) > 0 else np.empty((0,), dtype=scenarios.dtype)
            s_grp = groups[idx_arr] if len(idx_arr) > 0 else np.empty((0,), dtype=groups.dtype)

            np.savez_compressed(
                out_path / f"{split_name}.npz",
                X=s_X,
                y=s_y,
                ip_labels=s_ips,
                scenario_ids=s_sc,
                group_ids=s_grp,
                class_names=np.array(class_names),
            )
            dist = {name: int(np.sum(s_y == idx)) for idx, name in enumerate(class_names)}
            stats[split_name] = {
                "count": len(s_y),
                "ratio": round(len(s_y) / n_samples, 3),
                "unique_groups": len(set(str(g) for g in s_grp)),
                "distribution": dist,
            }

        stats["zero_group_leakage"] = zero_leakage
        return stats
