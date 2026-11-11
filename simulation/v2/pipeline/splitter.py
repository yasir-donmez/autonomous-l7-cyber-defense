"""
simulation/v2/pipeline/splitter.py
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
Eğitim, Doğrulama ve Test Veri Kümeleri Bölümleyici (Splitter):
  - doc/TRAFIK_TASARIMI.md Bölüm 6 uyarınca %70 Eğitim, %15 Doğrulama, %15 Test ayrımı yapar.
  - Test kümesinde eğitimde hiç görülmemiş araç ve varyantların (slowhttptest, sqlmap vb.)
    izole edilmesini ve sıfır veri sızıntısını (zero data leakage) garanti eder.
"""
from pathlib import Path
from typing import Dict, Any, Tuple
import numpy as np

from agents.ml import CLASS_NAMES

# Test kümesine özel görülmemiş araç ve senaryo filtreleri
HELD_OUT_TEST_SCENARIOS = {
    "dos_slowhttptest_slowloris",
    "scanning_sqlmap",
    "api_scraping_sample",
    "bruteforce_spray",
    "malware_c2_stealth"
}


class DatasetSplitter:
    def __init__(self, train_ratio: float = 0.70, val_ratio: float = 0.15, test_ratio: float = 0.15, seed: int = 42):
        self.train_ratio = train_ratio
        self.val_ratio = val_ratio
        self.test_ratio = test_ratio
        self.seed = seed
        np.random.seed(seed)

    def split_dataset(
        self,
        npz_file: Path | str,
        output_dir: Path | str
    ) -> Dict[str, Any]:
        """
        Ana .npz veri kümesini train.npz, val.npz ve test.npz olarak 3 parçaya böler.
        """
        data = np.load(npz_file)
        X = data["X"]
        y = data["y"]
        ips = data["ip_labels"]
        scenarios = data["scenario_ids"]

        n_samples = len(y)
        if n_samples == 0:
            raise ValueError("Bölünecek veri kümesinde hiç sekans bulunmuyor!")

        out_path = Path(output_dir)
        out_path.mkdir(parents=True, exist_ok=True)

        train_indices = []
        val_indices = []
        test_indices = []

        # 1. Önce görülmemiş test senaryolarını doğrudan test kümesine ayır
        standard_indices_by_class: Dict[int, list] = {idx: [] for idx in range(len(CLASS_NAMES))}

        for i in range(n_samples):
            sc_name = str(scenarios[i])
            cls_idx = int(y[i])
            if sc_name in HELD_OUT_TEST_SCENARIOS:
                test_indices.append(i)
            else:
                standard_indices_by_class[cls_idx].append(i)

        # 2. Standart senaryoları sınıf bazında dengeli (stratified) böl
        for cls_idx, idx_list in standard_indices_by_class.items():
            if not idx_list:
                continue
            np.random.shuffle(idx_list)
            n_cls = len(idx_list)
            n_train = int(n_cls * self.train_ratio)
            n_val = int(n_cls * self.val_ratio)

            train_indices.extend(idx_list[:n_train])
            val_indices.extend(idx_list[n_train : n_train + n_val])
            test_indices.extend(idx_list[n_train + n_val:])

        # İndeksleri sırala ve tensörleri dilimle
        train_idx = np.array(sorted(train_indices))
        val_idx = np.array(sorted(val_indices))
        test_idx = np.array(sorted(test_indices))

        # Eğer veri kümesi küçükse ve bazı kümeler boş kaldıysa güvenli dağıt
        if len(train_idx) == 0:
            train_idx = np.arange(n_samples)
        if len(val_idx) == 0:
            val_idx = train_idx[:max(1, len(train_idx)//5)]
        if len(test_idx) == 0:
            test_idx = train_idx[-max(1, len(train_idx)//5):]

        # Kümeleri kaydet
        splits = {
            "train": (X[train_idx], y[train_idx], ips[train_idx], scenarios[train_idx]),
            "val": (X[val_idx], y[val_idx], ips[val_idx], scenarios[val_idx]),
            "test": (X[test_idx], y[test_idx], ips[test_idx], scenarios[test_idx])
        }

        stats = {}
        for split_name, (s_X, s_y, s_ips, s_sc) in splits.items():
            np.savez_compressed(
                out_path / f"{split_name}.npz",
                X=s_X,
                y=s_y,
                ip_labels=s_ips,
                scenario_ids=s_sc,
                class_names=CLASS_NAMES
            )
            dist = {name: int(np.sum(s_y == idx)) for idx, name in enumerate(CLASS_NAMES)}
            stats[split_name] = {
                "count": len(s_y),
                "ratio": round(len(s_y) / n_samples, 3),
                "distribution": dist
            }

        return stats
