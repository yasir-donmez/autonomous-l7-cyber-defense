"""
agents.ml.train
~~~~~~~~~~~~~~~
CyberHybridNet Derin Öğrenme Model Eğitimi ve Performans Değerlendirme Modülü

GPU Hızlandırma: PyTorch CUDA (NVIDIA GeForce RTX 4050 Laptop GPU)
Optimizasyon: AdamW + CosineAnnealingLR + Ağırlıklı CrossEntropyLoss
Değerlendirme: Accuracy, Precision, Recall, F1-Score, Karışıklık Matrisi, Çıkarsama Gecikmesi (Latency)
"""

import os
import sys
import time
import json
import numpy as np
import torch
import torch.nn as nn
from torch.utils.data import DataLoader, TensorDataset

if sys.stdout and hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:
        pass

from agents.ml.model import CyberHybridNet, CLASS_NAMES, NUM_CLASSES
from agents.ml.dataset import build_dataset, CyberSequenceDataset

def compute_metrics(y_true: np.ndarray, y_pred: np.ndarray) -> dict:
    """Saf NumPy ile tüm sınıflar için Precision, Recall, F1 ve Accuracy hesaplar."""
    accuracy = float(np.mean(y_true == y_pred))
    conf_matrix = np.zeros((NUM_CLASSES, NUM_CLASSES), dtype=int)
    for t, p in zip(y_true, y_pred):
        conf_matrix[t, p] += 1

    per_class = {}
    f1_list = []
    precision_list = []
    recall_list = []

    for i, c_name in enumerate(CLASS_NAMES):
        tp = conf_matrix[i, i]
        fp = np.sum(conf_matrix[:, i]) - tp
        fn = np.sum(conf_matrix[i, :]) - tp
        tn = np.sum(conf_matrix) - (tp + fp + fn)

        prec = float(tp / (tp + fp)) if (tp + fp) > 0 else 0.0
        rec = float(tp / (tp + fn)) if (tp + fn) > 0 else 0.0
        f1 = float(2 * prec * rec / (prec + rec)) if (prec + rec) > 0 else 0.0

        per_class[c_name] = {
            "precision": round(prec, 4),
            "recall": round(rec, 4),
            "f1_score": round(f1, 4),
            "support": int(np.sum(conf_matrix[i, :]))
        }
        f1_list.append(f1)
        precision_list.append(prec)
        recall_list.append(rec)

    # False Positive Rate on legitimate traffic (NORMAL + FLASH_CROWD)
    # Meşru sınıfların (0 ve 1) saldırı (2,3,4,5) olarak yanlış sınıflandırılma oranı
    legit_total = np.sum(conf_matrix[0, :]) + np.sum(conf_matrix[1, :])
    false_positives = (
        np.sum(conf_matrix[0, 2:]) + np.sum(conf_matrix[1, 2:])
    )
    fpr_legit = float(false_positives / legit_total) if legit_total > 0 else 0.0

    return {
        "accuracy": round(accuracy, 4),
        "macro_precision": round(float(np.mean(precision_list)), 4),
        "macro_recall": round(float(np.mean(recall_list)), 4),
        "macro_f1": round(float(np.mean(f1_list)), 4),
        "fpr_on_legitimate": round(fpr_legit, 4),
        "per_class": per_class,
        "confusion_matrix": conf_matrix.tolist()
    }

def train_model(
    data_path: str = "agents/ml/data/cyber_traffic_sequences.npz",
    output_dir: str = "agents/ml/weights",
    epochs: int = 25,
    batch_size: int = 64,
    learning_rate: float = 1e-3,
    samples_per_class: int = 3000,
    force_rebuild: bool = False
) -> dict:
    os.makedirs(output_dir, exist_ok=True)

    expected_total = samples_per_class * NUM_CLASSES

    # 1. Veri kümesini yükle veya oluştur
    X = None
    y = None
    if force_rebuild or not os.path.exists(data_path):
        print(f"Dataset oluşturuluyor ({samples_per_class} örnek/sınıf -> {expected_total} toplam)...")
        X, y, _ = build_dataset(samples_per_class=samples_per_class)
    else:
        need_rebuild = False
        try:
            with np.load(data_path) as loaded:
                if len(loaded["y"]) != expected_total:
                    need_rebuild = True
                else:
                    X = np.array(loaded["X"])
                    y = np.array(loaded["y"])
        except Exception:
            need_rebuild = True

        if need_rebuild:
            print(f"Veri kümesi hedeflenen ({expected_total}) ile eşleşmiyor veya bozuk. Yeniden üretiliyor...")
            try:
                os.remove(data_path)
            except Exception:
                pass
            X, y, _ = build_dataset(samples_per_class=samples_per_class)
        else:
            print(f"Mevcut {len(y)} örnekli veri kümesi başarıyla yüklendi: {data_path}")

    num_samples = len(y)
    print(f"Toplam örnek sayısı: {num_samples} (Şekil: {X.shape})")

    # 2. Train / Val / Test Split (70% / 15% / 15%)
    idx = np.arange(num_samples)
    np.random.seed(42)
    np.random.shuffle(idx)

    train_end = int(0.70 * num_samples)
    val_end = int(0.85 * num_samples)

    train_idx = idx[:train_end]
    val_idx = idx[train_end:val_end]
    test_idx = idx[val_end:]

    X_train, y_train = X[train_idx], y[train_idx]
    X_val, y_val = X[val_idx], y[val_idx]
    X_test, y_test = X[test_idx], y[test_idx]

    # 3. Feature Normalization (Z-score hesaplama)
    # mean ve std eğitim kümesinden hesaplanır [24]
    norm_mean = np.mean(X_train, axis=(0, 1)).astype(np.float32)
    norm_std = (np.std(X_train, axis=(0, 1)) + 1e-6).astype(np.float32)

    X_train_norm = (X_train - norm_mean) / norm_std
    X_val_norm = (X_val - norm_mean) / norm_std
    X_test_norm = (X_test - norm_mean) / norm_std

    # Normalizasyon istatistiklerini kaydet
    norm_path = os.path.join(output_dir, "norm_stats.npz")
    np.savez_compressed(norm_path, mean=norm_mean, std=norm_std)
    print(f"Normalizasyon parametreleri kaydedildi: {norm_path}")

    # 4. PyTorch DataLoaders
    train_loader = DataLoader(
        TensorDataset(torch.tensor(X_train_norm, dtype=torch.float32), torch.tensor(y_train, dtype=torch.long)),
        batch_size=batch_size,
        shuffle=True
    )
    val_loader = DataLoader(
        TensorDataset(torch.tensor(X_val_norm, dtype=torch.float32), torch.tensor(y_val, dtype=torch.long)),
        batch_size=batch_size,
        shuffle=False
    )
    test_loader = DataLoader(
        TensorDataset(torch.tensor(X_test_norm, dtype=torch.float32), torch.tensor(y_test, dtype=torch.long)),
        batch_size=batch_size,
        shuffle=False
    )

    # 5. Device Setup (NVIDIA GPU if available)
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    print(f"[Device]: {device} ({torch.cuda.get_device_name(0) if torch.cuda.is_available() else 'CPU'})")

    model = CyberHybridNet(num_features=24, seq_len=8, num_classes=NUM_CLASSES).to(device)

    # Sınıf dengesizliği ve meşru kullanıcıları korumak için Loss Ağırlıkları
    # NORMAL (0) ve FLASH_CROWD (1) yanlış sınıflandırılmasına daha yüksek ceza (1.5x)
    class_weights = torch.tensor([1.5, 1.5, 1.0, 1.0, 1.0, 1.0], dtype=torch.float32).to(device)
    criterion = nn.CrossEntropyLoss(weight=class_weights)

    optimizer = torch.optim.AdamW(model.parameters(), lr=learning_rate, weight_decay=1e-4)
    scheduler = torch.optim.lr_scheduler.CosineAnnealingLR(optimizer, T_max=epochs, eta_min=1e-5)

    best_val_f1 = 0.0
    best_weights_path = os.path.join(output_dir, "cyber_hybrid_net.pt")
    history = []

    print(f"\n[Training Started]: {epochs} Epochs, Batch Size: {batch_size}...")
    start_train_time = time.time()

    for epoch in range(1, epochs + 1):
        # Training Phase
        model.train()
        train_loss = 0.0
        train_correct = 0
        train_total = 0

        for batch_x, batch_y in train_loader:
            batch_x, batch_y = batch_x.to(device), batch_y.to(device)

            optimizer.zero_grad()
            logits, _ = model(batch_x)
            loss = criterion(logits, batch_y)
            loss.backward()
            nn.utils.clip_grad_norm_(model.parameters(), max_norm=1.5)
            optimizer.step()

            train_loss += loss.item() * len(batch_y)
            preds = torch.argmax(logits, dim=-1)
            train_correct += (preds == batch_y).sum().item()
            train_total += len(batch_y)

        train_loss /= train_total
        train_acc = train_correct / train_total
        scheduler.step()

        # Validation Phase
        model.eval()
        val_loss = 0.0
        val_preds = []
        val_trues = []

        with torch.no_grad():
            for batch_x, batch_y in val_loader:
                batch_x, batch_y = batch_x.to(device), batch_y.to(device)
                logits, _ = model(batch_x)
                loss = criterion(logits, batch_y)
                val_loss += loss.item() * len(batch_y)
                preds = torch.argmax(logits, dim=-1)

                val_preds.extend(preds.cpu().numpy())
                val_trues.extend(batch_y.cpu().numpy())

        val_loss /= len(val_trues)
        val_metrics = compute_metrics(np.array(val_trues), np.array(val_preds))
        val_f1 = val_metrics["macro_f1"]

        history.append({
            "epoch": epoch,
            "train_loss": round(train_loss, 4),
            "train_acc": round(train_acc, 4),
            "val_loss": round(val_loss, 4),
            "val_acc": val_metrics["accuracy"],
            "val_f1": val_f1
        })

        if epoch % 5 == 0 or epoch == epochs or val_f1 > best_val_f1:
            print(f"Epoch [{epoch:02d}/{epochs:02d}] -> Train Loss: {train_loss:.4f}, Acc: {train_acc:.4f} | Val Loss: {val_loss:.4f}, Val Acc: {val_metrics['accuracy']:.4f}, Macro-F1: {val_f1:.4f}")

        if val_f1 > best_val_f1:
            best_val_f1 = val_f1
            torch.save({
                "model_state_dict": model.state_dict(),
                "num_features": 24,
                "seq_len": 8,
                "num_classes": NUM_CLASSES,
                "class_names": CLASS_NAMES,
                "norm_mean": norm_mean.tolist(),
                "norm_std": norm_std.tolist(),
                "val_f1": val_f1,
                "epoch": epoch
            }, best_weights_path)

    total_train_sec = round(time.time() - start_train_time, 2)
    print(f"\n[Training Finished]: Duration: {total_train_sec}s | Best Val F1: {best_val_f1:.4f}")

    # 6. Test Seti Üzerinde Kapsamlı Değerlendirme
    print("\n[Evaluating on Test Set]...")
    checkpoint = torch.load(best_weights_path, map_location=device)
    model.load_state_dict(checkpoint["model_state_dict"])
    model.eval()

    test_preds = []
    test_trues = []
    latencies = []

    with torch.no_grad():
        for batch_x, batch_y in test_loader:
            batch_x = batch_x.to(device)
            t0 = time.perf_counter()
            logits, attn = model(batch_x)
            t_dur = (time.perf_counter() - t0) * 1000.0 / len(batch_y)
            latencies.append(t_dur)

            preds = torch.argmax(logits, dim=-1)
            test_preds.extend(preds.cpu().numpy())
            test_trues.extend(batch_y.numpy())

    test_metrics = compute_metrics(np.array(test_trues), np.array(test_preds))
    avg_latency_ms = round(float(np.mean(latencies)), 3)

    report = {
        "model_name": "CyberHybridNet (1D-CNN + BiLSTM + Temporal Attention)",
        "device": str(device),
        "gpu_name": torch.cuda.get_device_name(0) if torch.cuda.is_available() else "None",
        "training_time_seconds": total_train_sec,
        "epochs": epochs,
        "batch_size": batch_size,
        "avg_inference_latency_ms": avg_latency_ms,
        "overall_metrics": {
            "accuracy": test_metrics["accuracy"],
            "macro_precision": test_metrics["macro_precision"],
            "macro_recall": test_metrics["macro_recall"],
            "macro_f1": test_metrics["macro_f1"],
            "false_positive_rate_on_legitimate": test_metrics["fpr_on_legitimate"]
        },
        "per_class_metrics": test_metrics["per_class"],
        "confusion_matrix": test_metrics["confusion_matrix"],
        "class_names": CLASS_NAMES,
        "training_history": history
    }

    report_path = os.path.join(output_dir, "training_report.json")
    with open(report_path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, ensure_ascii=False)

    print(f"\n================ MODEL BAŞARI RAPORU ================")
    print(f"Genel Doğruluk (Accuracy)  : %{test_metrics['accuracy'] * 100:.2f}")
    print(f"Macro F1 Skoru             : %{test_metrics['macro_f1'] * 100:.2f}")
    print(f"Macro Precision            : %{test_metrics['macro_precision'] * 100:.2f}")
    print(f"Macro Recall               : %{test_metrics['macro_recall'] * 100:.2f}")
    print(f"Meşru Trafikte Hata (FPR)  : %{test_metrics['fpr_on_legitimate'] * 100:.2f}")
    print(f"Tek Örnek Çıkarsama Süresi : {avg_latency_ms:.3f} ms")
    print(f"Rapor Kaydedildi           : {report_path}")
    print(f"Ağırlıklar Kaydedildi      : {best_weights_path}")
    print(f"=====================================================")

    return report

if __name__ == "__main__":
    train_model(epochs=25, batch_size=64, samples_per_class=3000, force_rebuild=True)
