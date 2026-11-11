"""
agents.ml.model
~~~~~~~~~~~~~~~
CyberHybridNet: Çok Boyutlu Derin Öğrenme Siber Saldırı Tespit Modeli

Mimari Tasarımı:
  1. Mekânsal Öznitelik Çıkarıcı (1D-CNN):
     - Yerel öznitelik ve imza kombinasyonlarını (SQLi, XSS, entropi, akış hızı) öğrenir.
     - Conv1d + BatchNorm1d + GELU + Dropout blokları.
  2. Zamansal Dinamik Modelleyici (Çift Yönlü BiLSTM):
     - Zamansal saldırı dinamiklerini (pulsating waves, beaconing periyotları, kademeli fuzzing)
       ileri ve geri yönde modelleyerek sequence bağımlılıklarını çıkarır.
  3. Çok Başlıklı Zamansal Öz-Dikkat Mekanizması (Temporal Multi-Head Self-Attention):
     - Hangi zaman adımlarının ve saldırı mikro-darbelerinin kararda belirleyici olduğunu ağırlar.
     - Açıklanabilirlik (Explainability) için zamansal dikkat ağırlıklarını (attention weights) dışa sunar.
  4. Sınıflandırma Kafası (Classification Head):
     - 6 sınıfa ait logitleri ve olasılık dağılımlarını üretir:
       0: NORMAL, 1: FLASH_CROWD, 2: DOS, 3: BRUTEFORCE, 4: SCANNING, 5: MALWARE.
"""

import torch
import torch.nn as nn
import torch.nn.functional as F
from typing import Tuple, Dict, Any, Optional
from agents.config import SEQ_LEN, NUM_FEATURES

CLASS_NAMES = [
    "NORMAL",
    "FLASH_CROWD",
    "DOS",
    "BRUTEFORCE",
    "SCANNING",
    "MALWARE"
]

NUM_CLASSES = len(CLASS_NAMES)

class TemporalAttention(nn.Module):
    """
    Açıklanabilir Zamansal Dikkat Mekanizması (Temporal Attention):
    BiLSTM çıkışındaki her zaman adımının önem katsayısını hesaplar ve
    dashboard görselleştirmesi için dikkat ağırlıklarını (attention_weights) döner.
    """
    def __init__(self, hidden_dim: int):
        super().__init__()
        self.projection = nn.Sequential(
            nn.Linear(hidden_dim, hidden_dim // 2),
            nn.Tanh(),
            nn.Linear(hidden_dim // 2, 1)
        )

    def forward(self, lstm_out: torch.Tensor) -> Tuple[torch.Tensor, torch.Tensor]:
        # lstm_out: [batch_size, seq_len, hidden_dim]
        energy = self.projection(lstm_out)  # [batch_size, seq_len, 1]
        weights = F.softmax(energy, dim=1)  # [batch_size, seq_len, 1]
        context = torch.sum(lstm_out * weights, dim=1)  # [batch_size, hidden_dim]
        attention_weights = weights.squeeze(-1)  # [batch_size, seq_len]
        return context, attention_weights

class CyberHybridNet(nn.Module):
    def __init__(
        self,
        num_features: int = NUM_FEATURES,
        seq_len: int = SEQ_LEN,
        cnn_channels: int = 64,
        lstm_hidden: int = 64,
        lstm_layers: int = 2,
        num_classes: int = NUM_CLASSES,
        dropout: float = 0.25
    ):
        super().__init__()
        self.num_features = num_features
        self.seq_len = seq_len
        self.num_classes = num_classes

        # 1. Spatial 1D-CNN Feature Extractor (over feature channels)
        # Giriş: [batch_size, in_channels=num_features, seq_len]
        self.cnn_block1 = nn.Sequential(
            nn.Conv1d(num_features, cnn_channels, kernel_size=3, padding=1),
            nn.BatchNorm1d(cnn_channels),
            nn.GELU(),
            nn.Dropout(dropout)
        )
        self.cnn_block2 = nn.Sequential(
            nn.Conv1d(cnn_channels, cnn_channels, kernel_size=3, padding=1),
            nn.BatchNorm1d(cnn_channels),
            nn.GELU(),
            nn.Dropout(dropout)
        )

        # 2. Bidirectional LSTM Sequence Modeler
        # BiLSTM girdisi: [batch_size, seq_len, cnn_channels]
        self.lstm = nn.LSTM(
            input_size=cnn_channels,
            hidden_size=lstm_hidden,
            num_layers=lstm_layers,
            bidirectional=True,
            batch_first=True,
            dropout=dropout if lstm_layers > 1 else 0.0
        )
        lstm_output_dim = lstm_hidden * 2  # Bidirectional

        # 3. Temporal Self-Attention
        self.attention = TemporalAttention(lstm_output_dim)

        # 4. Dense Classification Head
        self.classifier = nn.Sequential(
            nn.Linear(lstm_output_dim, 64),
            nn.LayerNorm(64),
            nn.GELU(),
            nn.Dropout(dropout),
            nn.Linear(64, num_classes)
        )

    def forward(self, x: torch.Tensor) -> Tuple[torch.Tensor, torch.Tensor]:
        """
        x: [batch_size, seq_len, num_features]
        Dönüş:
          logits: [batch_size, num_classes]
          attn_weights: [batch_size, seq_len]
        """
        batch_size = x.size(0)

        # 1D-CNN için kanalları transpose et: [batch_size, num_features, seq_len]
        x_cnn = x.transpose(1, 2)
        c1 = self.cnn_block1(x_cnn)
        c2 = self.cnn_block2(c1)

        # BiLSTM için [batch_size, seq_len, cnn_channels] biçimine geri dön
        lstm_in = c2.transpose(1, 2)
        lstm_out, _ = self.lstm(lstm_in)  # [batch_size, seq_len, lstm_hidden * 2]

        # Temporal Attention ile ağırlıklı bağlam vektörü oluştur
        context, attn_weights = self.attention(lstm_out)  # [batch, lstm_hidden * 2], [batch, seq_len]

        # Sınıflandırma logitleri
        logits = self.classifier(context)  # [batch, num_classes]

        return logits, attn_weights

    def predict_sample(
        self,
        sequence_tensor: torch.Tensor,
        temperature: float = 1.0
    ) -> Dict[str, Any]:
        """
        Tek bir örnek için olasılıkları ve en olası sınıfı hesaplar.
        sequence_tensor: [seq_len, num_features] veya [1, seq_len, num_features]
        """
        self.eval()
        with torch.no_grad():
            if sequence_tensor.dim() == 2:
                sequence_tensor = sequence_tensor.unsqueeze(0)
            logits, attn = self.forward(sequence_tensor)
            scaled_logits = logits / max(temperature, 0.01)
            probs = F.softmax(scaled_logits, dim=-1).squeeze(0).cpu().numpy()
            pred_idx = int(torch.argmax(logits, dim=-1).item())
            attn_list = attn.squeeze(0).cpu().numpy().tolist()

        return {
            "predicted_class_idx": pred_idx,
            "predicted_class_name": CLASS_NAMES[pred_idx],
            "confidence": float(probs[pred_idx]),
            "probabilities": {name: float(probs[i]) for i, name in enumerate(CLASS_NAMES)},
            "attention_weights": [round(w, 4) for w in attn_list]
        }
