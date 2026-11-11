"""
agents.ml.train
~~~~~~~~~~~~~~~
CyberHybridNet Derin Öğrenme Modeli Eğitimi ve Performans Değerlendirme Modülü:
  - Gerçek Nginx loglarından üretilmiş train.npz, val.npz ve test.npz (görülmemiş araçlar) kümelerini kullanır.
  - Kural 4 (Sıfır Veri Sızıntısı): Normalizasyon istatistikleri (norm_stats.npz: mean/std)
    SADECE train.npz üzerinden hesaplanır; val ve test bu parametrelerle normalize edilir.
  - Sınıf frekanslarına göre ağırlıklı CrossEntropyLoss + AdamW + CosineAnnealingLR.
  - test.npz üzerindeki GERÇEK sonuçları (Confusion Matrix, Precision/Recall/F1, hata analizi)
    training_report.json dosyasına kaydeder.
"""
import os
import sys
import time
import json
from pathlib import Path
import numpy as np
import torch
import torch.nn as nn
from torch.utils.data import DataLoader, TensorDataset

if sys.stdout and hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:
        pass

from agents.config import SEQ_LEN, NUM_FEATURES
from agents.ml.model import CyberHybridNet, CLASS_NAMES, NUM_CLASSES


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
        tp = int(conf_matrix[i, i])
        fp = int(np.sum(conf_matrix[:, i]) - tp)
        fn = int(np.sum(conf_matrix[i, :]) - tp)
        support = int(np.sum(conf_matrix[i, :]))

        prec = float(tp / (tp + fp)) if (tp + fp) > 0 else 0.0
        rec = float(tp / (tp + fn)) if (tp + fn) > 0 else 0.0
        f1 = float(2 * prec * rec / (prec + rec)) if (prec + rec) > 0 else 0.0

        per_class[c_name] = {
            "precision": round(prec, 4),
            "recall": round(rec, 4),
            "f1_score": round(f1, 4),
            "support": support
        }
        f1_list.append(f1)
        precision_list.append(prec)
        recall_list.append(rec)

    # Meşru sınıfların (NORMAL ve FLASH_CROWD) saldırı olarak yanlış sınıflandırılma oranı (FPR)
    legit_total = int(np.sum(conf_matrix[0, :]) + np.sum(conf_matrix[1, :]))
    false_positives = int(np.sum(conf_matrix[0, 2:]) + np.sum(conf_matrix[1, 2:]))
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
    data_dir: str = "agents/ml/data",
    output_dir: str = "agents/ml/weights",
    epochs: int = 30,
    batch_size: int = 32,
    learning_rate: float = 1e-3
) -> dict:
    os.makedirs(output_dir, exist_ok=True)
    d_dir = Path(data_dir)

    train_path = d_dir / "train.npz"
    val_path = d_dir / "val.npz"
    test_path = d_dir / "test.npz"

    if not train_path.exists() or not val_path.exists() or not test_path.exists():
        raise FileNotFoundError(f"Veri kümeleri bulunamadı ({train_path}, {val_path}, {test_path}). Önce run_simulation.py çalıştırılmalıdır.")

    # 1. Gerçek Veri Kümelerini Yükle
    train_data = np.load(train_path)
    val_data = np.load(val_path)
    test_data = np.load(test_path)

    X_train = np.array(train_data["X"], dtype=np.float32)
    y_train = np.array(train_data["y"], dtype=np.int64)

    X_val = np.array(val_data["X"], dtype=np.float32)
    y_val = np.array(val_data["y"], dtype=np.int64)

    X_test = np.array(test_data["X"], dtype=np.float32)
    y_test = np.array(test_data["y"], dtype=np.int64)
    test_scenarios = test_data.get("scenario_ids", np.array([]))

    print(f"--- Gerçek Veri Kümeleri Yüklendi ---")
    print(f"  * Train : {len(y_train)} sekans (Şekil: {X_train.shape})")
    print(f"  * Val   : {len(y_val)} sekans (Şekil: {X_val.shape})")
    print(f"  * Test  : {len(y_test)} sekans (Şekil: {X_test.shape}) [Görülmemiş Araçlar İzole]")

    # 2. Normalizasyon İstatistikleri (Kural 4: SADECE train kümesinden hesaplanır!)
    norm_mean = np.mean(X_train, axis=(0, 1)).astype(np.float32)
    norm_std = np.std(X_train, axis=(0, 1)).astype(np.float32)
    norm_std = np.where(norm_std < 1e-3, 1.0, norm_std).astype(np.float32)

    X_train_norm = (X_train - norm_mean) / norm_std
    X_val_norm = (X_val - norm_mean) / norm_std
    X_test_norm = (X_test - norm_mean) / norm_std

    norm_path = os.path.join(output_dir, "norm_stats.npz")
    np.savez_compressed(norm_path, mean=norm_mean, std=norm_std)
    print(f"  [✓] Normalizasyon parametreleri SADECE train üzerinden hesaplandı ve kaydedildi: {norm_path}")

    # 3. PyTorch DataLoaders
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

    # 4. Donanım ve Model Kurulumu
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    print(f"  [Device]: {device} ({torch.cuda.get_device_name(0) if torch.cuda.is_available() else 'CPU'})")

    model = CyberHybridNet(num_features=NUM_FEATURES, seq_len=SEQ_LEN, num_classes=NUM_CLASSES).to(device)

    # Sınıf Dengesizliği Dengeleme Ağırlıkları (Inverse Class Frequency)
    class_counts = np.bincount(y_train, minlength=NUM_CLASSES)
    total_samples = len(y_train)
    weights = []
    for c in range(NUM_CLASSES):
        count = max(class_counts[c], 1)
        w = total_samples / (NUM_CLASSES * count)
        weights.append(min(w, 8.0))
    # NORMAL ve FLASH_CROWD koruması için ilave ağırlık
    weights[0] *= 1.2
    weights[1] *= 1.2
    class_weights = torch.tensor(weights, dtype=torch.float32).to(device)

    criterion = nn.CrossEntropyLoss(weight=class_weights)
    optimizer = torch.optim.AdamW(model.parameters(), lr=learning_rate, weight_decay=1e-4)
    scheduler = torch.optim.lr_scheduler.CosineAnnealingLR(optimizer, T_max=epochs, eta_min=1e-5)

    best_val_f1 = -1.0
    best_val_loss = float("inf")
    best_score = -float("inf")
    best_weights_path = os.path.join(output_dir, "cyber_hybrid_net.pt")
    history = []

    print(f"\n--- [Model Eğitimi Başlatıldı]: {epochs} Epoch, Batch: {batch_size} ---")
    start_train_time = time.time()

    for epoch in range(1, epochs + 1):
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

        train_loss /= max(train_total, 1)
        train_acc = train_correct / max(train_total, 1)
        scheduler.step()

        # Doğrulama (Validation)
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

        val_loss /= max(len(val_trues), 1)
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

        score = (val_f1 * 10.0) - val_loss
        is_improved = score > best_score

        if epoch % 5 == 0 or epoch == epochs or is_improved:
            print(f"  Epoch [{epoch:02d}/{epochs:02d}] -> Train Loss: {train_loss:.4f}, Acc: {train_acc:.4f} | Val Loss: {val_loss:.4f}, Acc: {val_metrics['accuracy']:.4f}, Macro-F1: {val_f1:.4f}")

        if is_improved:
            best_score = score
            best_val_f1 = val_f1
            best_val_loss = val_loss
            torch.save({
                "epoch": epoch,
                "model_state_dict": model.state_dict(),
                "val_f1": best_val_f1,
                "val_loss": best_val_loss,
                "norm_mean": norm_mean.tolist(),
                "norm_std": norm_std.tolist()
            }, best_weights_path)

    training_time = round(time.time() - start_train_time, 2)
    print(f"  [✓] Eğitim tamamlandı ({training_time}s). En iyi ağırlıklar kaydedildi: {best_weights_path}")

    # 5. TEST AŞAMASI (Görülmemiş Araçlar ve Gerçek Başarım Değerlendirmesi)
    print(f"\n--- [Test Aşaması]: test.npz (Görülmemiş Araçlar) Değerlendiriliyor ---")
    checkpoint = torch.load(best_weights_path, map_location=device)
    model.load_state_dict(checkpoint["model_state_dict"])
    model.eval()

    test_preds = []
    test_trues = []
    latencies = []

    with torch.no_grad():
        for batch_x, batch_y in test_loader:
            batch_x, batch_y = batch_x.to(device), batch_y.to(device)
            t0 = time.perf_counter()
            logits, _ = model(batch_x)
            t1 = time.perf_counter()
            latencies.append((t1 - t0) * 1000.0 / len(batch_x))

            preds = torch.argmax(logits, dim=-1)
            test_preds.extend(preds.cpu().numpy())
            test_trues.extend(batch_y.cpu().numpy())

    y_test_arr = np.array(test_trues)
    y_pred_arr = np.array(test_preds)
    test_metrics = compute_metrics(y_test_arr, y_pred_arr)
    avg_latency = round(float(np.mean(latencies)), 4)

    print(f"  * Test Doğruluğu (Accuracy) : %{test_metrics['accuracy'] * 100:.2f}")
    print(f"  * Test Macro-F1 Skoru       : %{test_metrics['macro_f1'] * 100:.2f}")
    print(f"  * Ortalama Çıkarım Gecikmesi: {avg_latency} ms / örnek")
    print(f"  * Karışıklık Matrisi (Confusion Matrix):")
    for r_idx, row in enumerate(test_metrics["confusion_matrix"]):
        print(f"      {CLASS_NAMES[r_idx]:<12}: {row}")

    # Rapor nesnesi oluştur ve kaydet
    report = {
        "model_name": "CyberHybridNet (1D-CNN + BiLSTM + Single-Head Temporal Attention)",
        "device": str(device),
        "training_time_seconds": training_time,
        "epochs": epochs,
        "batch_size": batch_size,
        "avg_inference_latency_ms": avg_latency,
        "train_samples": len(y_train),
        "val_samples": len(y_val),
        "test_samples": len(y_test),
        "test_metrics": test_metrics,
        "history": history
    }

    report_path = os.path.join(output_dir, "training_report.json")
    with open(report_path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, ensure_ascii=False)
    print(f"  [✓] Test raporu kaydedildi: {report_path}\n")

    return report


if __name__ == "__main__":
    train_model(epochs=30, batch_size=32)
