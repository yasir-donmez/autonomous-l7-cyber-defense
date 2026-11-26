"""
agents.ml.inference
~~~~~~~~~~~~~~~~~~~
CyberHybridNet Canlı Çıkarsama ve Toplu İstemci Değerlendirme Motoru:
  - Eğitilmiş CyberHybridNet ağırlıklarını yükler.
  - Aktif tüm istemcilerin [K, SEQ_LEN, NUM_FEATURES] tensörlerini tek ileri geçişte
    (batch inference) değerlendirir.
  - Çıktıları IndictmentReport sözleşmesine dönüştürür.
"""

import os
import time
import numpy as np
import torch
import torch.nn.functional as F
from typing import Dict, Any, List, Optional

from agents.ml.model import CyberHybridNet, CLASS_NAMES, NUM_CLASSES
from agents.config import SEQ_LEN, NUM_FEATURES
from agents.ml.features import build_temporal_sequence
from agents.models import IndictmentReport

DEFAULT_WEIGHTS_PATH = os.path.join(os.path.dirname(__file__), "weights", "cyber_hybrid_net.pt")
DEFAULT_NORM_PATH = os.path.join(os.path.dirname(__file__), "weights", "norm_stats.npz")


class DLInferenceEngine:
    def __init__(
        self,
        weights_path: str = DEFAULT_WEIGHTS_PATH,
        norm_path: str = DEFAULT_NORM_PATH,
        device: Optional[str] = None,
    ):
        if device is None:
            self.device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
        else:
            self.device = torch.device(device)

        self.model = CyberHybridNet(num_features=NUM_FEATURES, seq_len=SEQ_LEN, num_classes=NUM_CLASSES)
        self.is_loaded = False
        self.norm_mean = np.zeros(NUM_FEATURES, dtype=np.float32)
        self.norm_std = np.ones(NUM_FEATURES, dtype=np.float32)
        self.class_names = list(CLASS_NAMES)

        self._load_weights(weights_path, norm_path)

    def _load_weights(self, weights_path: str, norm_path: str) -> None:
        if not os.path.exists(weights_path):
            print(f"[DLInferenceEngine]: Ağırlık dosyası bulunamadı ({weights_path}), model başlatılamadı.")
            return

        try:
            checkpoint = torch.load(weights_path, map_location=self.device, weights_only=False)
            self.model.load_state_dict(checkpoint["model_state_dict"])
            self.model.to(self.device)
            self.model.eval()

            if "norm_mean" in checkpoint and "norm_std" in checkpoint:
                self.norm_mean = np.array(checkpoint["norm_mean"], dtype=np.float32)
                self.norm_std = np.array(checkpoint["norm_std"], dtype=np.float32)
            elif os.path.exists(norm_path):
                norm_data = np.load(norm_path)
                self.norm_mean = norm_data["mean"]
                self.norm_std = norm_data["std"]

            self.is_loaded = True
            print(f"[DLInferenceEngine]: CyberHybridNet ağırlıkları başarıyla yüklendi ({self.device}).")
        except Exception as e:
            print(f"[DLInferenceEngine]: Ağırlık yükleme hatası: {e}")

    def predict_batch(self, sequences: np.ndarray) -> List[Dict[str, Any]]:
        """
        sequences: [batch_size, seq_len, num_features] ham öznitelik tensörü.
        Tek ileri geçişte tüm istemciler için tahmin listesi döner.
        """
        if len(sequences) == 0:
            return []

        if not self.is_loaded:
            default_probs = {name: (1.0 if name == "NORMAL" else 0.0) for name in self.class_names}
            default_attn = [round(1.0 / SEQ_LEN, 4)] * SEQ_LEN
            return [
                {
                    "predicted_class_idx": 0,
                    "predicted_class_name": "NORMAL",
                    "confidence": 1.0,
                    "probabilities": dict(default_probs),
                    "attention_weights": list(default_attn),
                    "inference_time_ms": 0.0,
                }
                for _ in range(len(sequences))
            ]

        seq_norm = np.clip((sequences - self.norm_mean) / self.norm_std, -10.0, 10.0)
        tensor_in = torch.tensor(seq_norm, dtype=torch.float32, device=self.device)

        t0 = time.perf_counter()
        with torch.no_grad():
            logits, attn = self.model(tensor_in)
            probs_batch = F.softmax(logits, dim=-1).cpu().numpy()
            pred_indices = torch.argmax(logits, dim=-1).cpu().numpy()
            attn_batch = attn.cpu().numpy()
        total_ms = (time.perf_counter() - t0) * 1000.0
        per_sample_ms = round(total_ms / max(len(sequences), 1), 3)

        results: List[Dict[str, Any]] = []
        for idx in range(len(sequences)):
            p_idx = int(pred_indices[idx])
            probs = probs_batch[idx]
            attn_list = attn_batch[idx].tolist()
            results.append({
                "predicted_class_idx": p_idx,
                "predicted_class_name": self.class_names[p_idx],
                "confidence": float(probs[p_idx]),
                "probabilities": {name: round(float(probs[i]), 4) for i, name in enumerate(self.class_names)},
                "attention_weights": [round(float(w), 4) for w in attn_list],
                "inference_time_ms": per_sample_ms,
            })
        return results

    def predict_sequence(self, sequence: np.ndarray) -> Dict[str, Any]:
        """Tekil [seq_len, num_features] sekans için tahmin üretir."""
        return self.predict_batch(np.expand_dims(sequence, axis=0))[0]

    def _build_report(
        self,
        ip: str,
        seq: np.ndarray,
        pred: Dict[str, Any],
        forensic_context: Optional[str] = None,
    ) -> IndictmentReport:
        threat_type = pred["predicted_class_name"]
        confidence = pred["confidence"]
        is_threat = threat_type not in {"NORMAL", "FLASH_CROWD"}
        target_ip = ip if is_threat else ""

        if threat_type == "C2_EXFIL":
            candidate_action = "isolate"
        elif is_threat:
            candidate_action = "block_at_gateway"
        else:
            candidate_action = "observe"

        attn = pred["attention_weights"]
        top_step_idx = int(np.argmax(attn)) + 1
        top_step_weight = round(max(attn) * 100, 1)

        last_vec = seq[-1]
        evidence_parts: List[str] = []
        if threat_type == "L7_DOS":
            evidence_parts.append(
                f"Hız: {last_vec[0]:.1f} req/s, 5s Zirve: {int(last_vec[1])} istek, "
                f"408 Timeout: %{int(last_vec[9]*100)}, Küresel Pay: %{int(last_vec[17]*100)}"
            )
        elif threat_type == "BRUTE_FORCE":
            evidence_parts.append(
                f"401 Hata Oranı: %{int(last_vec[8]*100)}, POST Oranı: %{int(last_vec[6]*100)}"
            )
        elif threat_type == "WEB_SCAN":
            evidence_parts.append(
                f"404 Oranı: %{int(last_vec[10]*100)}, Tekil Yol Oranı: %{int(last_vec[12]*100)}, "
                f"OWASP İmza Skoru: {max(last_vec[20], last_vec[21], last_vec[22]):.2f}"
            )
        elif threat_type == "C2_EXFIL":
            evidence_parts.append(
                f"C2 Beaconing Skoru: {last_vec[5]:.2f} (CV: {last_vec[4]:.3f}), "
                f"URI Entropisi: {last_vec[19]:.2f}, Ort. Yanıt: {int(last_vec[14])} Bayt"
            )
        elif threat_type == "FLASH_CROWD":
            evidence_parts.append(
                f"Dağıtık Meşru Hacim: %{int(last_vec[7]*100)} 2xx yanıt, dengeli kaynak dağılımı"
            )
        else:
            evidence_parts.append("Olağan parametreler ve temiz referans taban çizgisi")

        if forensic_context:
            evidence_parts.append(forensic_context)

        thought = (
            f"CyberHybridNet (1D-CNN + BiLSTM + Additive Attention): [{threat_type}] teşhisi konuldu "
            f"(%{int(confidence*100)} güven). Zamansal dikkat {top_step_idx}. adımda yoğunlaştı (%{top_step_weight})."
        )

        key_features = {
            "req_rate": round(float(last_vec[0]), 2),
            "peak_5s": int(last_vec[1]),
            "cv": round(float(last_vec[4]), 3),
            "beacon_score": round(float(last_vec[5]), 3),
            "status_2xx_ratio": round(float(last_vec[7]), 3),
            "status_401_ratio": round(float(last_vec[8]), 3),
            "status_408_ratio": round(float(last_vec[9]), 3),
            "status_404_ratio": round(float(last_vec[10]), 3),
            "avg_bytes_sent": round(float(last_vec[14]), 1),
            "global_ip_share": round(float(last_vec[17]), 3),
            "uri_entropy_avg": round(float(last_vec[19]), 2),
            "sqli_score_max": round(float(last_vec[20]), 2),
            "xss_score_max": round(float(last_vec[21]), 2),
            "traversal_score_max": round(float(last_vec[22]), 2),
        }

        return IndictmentReport(
            is_threat=is_threat,
            threat_type=threat_type,
            confidence=confidence,
            target_ip=target_ip,
            candidate_action=candidate_action,
            forensic_evidence="; ".join(evidence_parts),
            thought_process=thought,
            class_probabilities=pred["probabilities"],
            attention_weights=pred["attention_weights"],
            attention_peak_step=top_step_idx,
            key_features=key_features,
            inference_latency_ms=pred["inference_time_ms"],
        )

    def evaluate_batch(
        self,
        ip_step_vectors: Dict[str, List[np.ndarray]],
    ) -> List[IndictmentReport]:
        """Tüm aktif istemcileri tek batch ileri geçişinde değerlendirir."""
        if not ip_step_vectors:
            return []
        ips = list(ip_step_vectors.keys())
        seqs = np.stack(
            [build_temporal_sequence(ip_step_vectors[ip], target_len=SEQ_LEN) for ip in ips],
            axis=0,
        )
        preds = self.predict_batch(seqs)
        return [self._build_report(ip, seqs[idx], preds[idx]) for idx, ip in enumerate(ips)]

    def evaluate_ip(
        self,
        ip: str,
        step_vectors: List[np.ndarray],
        forensic_context: Optional[str] = None,
    ) -> IndictmentReport:
        """Tek bir istemcinin zaman adımlarını değerlendirir."""
        seq = build_temporal_sequence(step_vectors, target_len=SEQ_LEN)
        pred = self.predict_sequence(seq)
        return self._build_report(ip, seq, pred, forensic_context=forensic_context)


default_engine = DLInferenceEngine()
