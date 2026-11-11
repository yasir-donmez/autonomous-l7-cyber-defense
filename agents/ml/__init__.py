"""
agents.ml
~~~~~~~~~
Otonom Siber Savunma Derin Öğrenme Paketi (Deep Learning Intrusion Detection Package)
"""

try:
    from agents.ml.model import CyberHybridNet, TemporalAttention, CLASS_NAMES, NUM_CLASSES
except ImportError:
    CLASS_NAMES = ["NORMAL", "FLASH_CROWD", "DOS", "BRUTEFORCE", "SCANNING", "MALWARE"]
    NUM_CLASSES = len(CLASS_NAMES)
    CyberHybridNet = None
    TemporalAttention = None

from agents.ml.features import (
    NUM_FEATURES,
    SEQ_LEN,
    FEATURE_NAMES,
    extract_step_features,
    build_temporal_sequence,
    compute_shannon_entropy,
    sqli_signature_score,
    xss_signature_score,
    path_traversal_score,
    special_char_ratio
)

try:
    from agents.ml.inference import DLInferenceEngine, default_engine
except ImportError:
    DLInferenceEngine = None
    default_engine = None

__all__ = [
    "CyberHybridNet",
    "TemporalAttention",
    "CLASS_NAMES",
    "NUM_CLASSES",
    "NUM_FEATURES",
    "SEQ_LEN",
    "FEATURE_NAMES",
    "extract_step_features",
    "build_temporal_sequence",
    "compute_shannon_entropy",
    "sqli_signature_score",
    "xss_signature_score",
    "path_traversal_score",
    "special_char_ratio",
    "DLInferenceEngine",
    "default_engine"
]
