"""
agents.behavior
~~~~~~~~~~~~~~~
İstemci Kayan Pencere Davranış ve Sekans Tamponu (24s = 8 x 3s):
  - Her istemci IP'si için son SEQUENCE_WINDOW_SECONDS (24 sn) ham olayları tutar.
  - Her 3 saniyelik adımda 24 boyutlu öznitelik vektörünü (agents.ml.features) çıkarır
    ve CyberHybridNet'in beklediği [SEQ_LEN, NUM_FEATURES] sekans tamponunu besler.
  - Eski LLM prompt tablosu ve kural sınıflandırıcısı içermez.
"""
from collections import deque
from typing import Dict, List, Optional, Tuple
import numpy as np

from agents.config import (
    ALLOWLIST,
    SENSITIVE_ENDPOINTS,
    SEQUENCE_WINDOW_SECONDS,
    WINDOW_SIZE_SECONDS,
    SEQ_LEN,
    NUM_FEATURES,
    BEACON_MIN_SAMPLES,
)
from agents.ml.features import extract_step_features, build_temporal_sequence

PROTECTED_NAMES = {"cyber-simulation", "simulation", "gateway", "nginx-gateway"}


def is_protected(ip: str) -> bool:
    return ip in ALLOWLIST or ip in PROTECTED_NAMES


def _peak_in_span(ts: List[float], span: float) -> int:
    best = 0
    j = 0
    for i in range(len(ts)):
        while ts[i] - ts[j] > span:
            j += 1
        best = max(best, i - j + 1)
    return best


def _cv(ts: List[float]) -> Tuple[Optional[float], int, Optional[float]]:
    """(cv, aralık_sayısı, ortalama_aralık). Ölçülemiyorsa None döner."""
    iv = [b - a for a, b in zip(ts, ts[1:]) if b - a > 0.001]
    if len(iv) < 3:
        return None, len(iv), None
    m = sum(iv) / len(iv)
    sd = (sum((x - m) ** 2 for x in iv) / len(iv)) ** 0.5
    return (sd / m if m > 0 else None), len(iv), m


def _is_sensitive(path: str) -> bool:
    return any(path == s or path.startswith(s.rstrip("/") + "/") for s in SENSITIVE_ENDPOINTS)


class BehaviorTracker:
    """IP başına 24 saniyelik kayan olay ve 8-adımlık özellik sekansı yöneticisi."""

    def __init__(self, window_s: float = SEQUENCE_WINDOW_SECONDS):
        self.window_s = window_s
        # ip -> deque[(t, status, base_path, bytes)]
        self.events: Dict[str, deque] = {}
        # ip -> mevcut 3s adımındaki ham istek sözlükleri
        self.current_window_reqs: Dict[str, List[dict]] = {}
        # ip -> son SEQ_LEN adet 24-boyutlu öznitelik vektörü
        self.step_vectors: Dict[str, deque] = {}

    def reset(self) -> None:
        self.events.clear()
        self.current_window_reqs.clear()
        self.step_vectors.clear()

    def add(
        self,
        ip: str,
        t: float,
        status: int,
        base_path: str,
        nbytes: int,
        full_uri: str = "",
        method: str = "GET",
        latency: float = 0.01,
        request_body: str = "",
    ) -> None:
        self.events.setdefault(ip, deque()).append((t, status, base_path, nbytes))
        self.current_window_reqs.setdefault(ip, []).append({
            "t": t,
            "status": status,
            "base_path": base_path,
            "bytes_sent": nbytes,
            "uri": full_uri or base_path,
            "method": method,
            "request_time": latency,
            "request_body": request_body,
        })

    def evict(self, now: float) -> None:
        cutoff = now - self.window_s
        for ip in list(self.events.keys()):
            dq = self.events[ip]
            while dq and dq[0][0] < cutoff:
                dq.popleft()
            if not dq:
                del self.events[ip]
                self.step_vectors.pop(ip, None)

    def commit_window_step(
        self,
        duration: float = float(WINDOW_SIZE_SECONDS),
        global_total: int = 1,
        global_unique_ips: int = 1,
    ) -> None:
        """
        Mevcut pencerede biriken isteklerden her aktif IP için 24 boyutlu öznitelik vektörü
        çıkarır. Zamanlama kararlılığı (cv, beacon_score) 24 saniyelik kayan zaman damgası
        geçmişiyle hesaplanır (simulation/pipeline/dataset_builder.py ile birebir aynı).
        """
        for ip, reqs in self.current_window_reqs.items():
            if reqs:
                rolling_ts = [e[0] for e in self.events.get(ip, ())]
                vec = extract_step_features(
                    reqs,
                    duration=duration,
                    global_total_reqs=max(global_total, 1),
                    global_unique_ips=max(global_unique_ips, 1),
                    rolling_timestamps=rolling_ts,
                )
                self.step_vectors.setdefault(ip, deque(maxlen=SEQ_LEN)).append(vec)
        self.current_window_reqs.clear()

    def get_ip_sequence(self, ip: str) -> np.ndarray:
        """Hedef IP için (SEQ_LEN=8, NUM_FEATURES=24) tensörünü döner."""
        if ip in self.step_vectors and len(self.step_vectors[ip]) > 0:
            return build_temporal_sequence(list(self.step_vectors[ip]), target_len=SEQ_LEN)
        if ip in self.current_window_reqs and self.current_window_reqs[ip]:
            rolling_ts = [e[0] for e in self.events.get(ip, ())]
            vec = extract_step_features(self.current_window_reqs[ip], rolling_timestamps=rolling_ts)
            return build_temporal_sequence([vec], target_len=SEQ_LEN)
        return np.zeros((SEQ_LEN, NUM_FEATURES), dtype=np.float32)

    def get_active_step_vectors(self, ips: Optional[List[str]] = None, exclude_protected: bool = True) -> Dict[str, List[np.ndarray]]:
        """Toplu çıkarım (batch inference) için aktif IP -> adım vektörleri sözlüğü döner."""
        target_ips = ips if ips is not None else list(self.step_vectors.keys())
        out: Dict[str, List[np.ndarray]] = {}
        for ip in target_ips:
            if not ip or (exclude_protected and is_protected(ip)):
                continue
            vecs = list(self.step_vectors.get(ip, ()))
            if vecs:
                out[ip] = vecs
        return out

    def snapshot(self) -> Dict[str, dict]:
        snap: Dict[str, dict] = {}
        for ip, dq in self.events.items():
            ev = sorted(dq, key=lambda e: e[0])
            ts = [e[0] for e in ev]
            paths = {e[2] for e in ev}
            p404 = {e[2] for e in ev if e[1] == 404}
            total_b = sum(e[3] for e in ev)
            sens = [e for e in ev if _is_sensitive(e[2])]

            flows: Dict[str, List[float]] = {}
            for e in ev:
                flows.setdefault(e[2], []).append(e[0])
            beacon = None
            for path, fts in flows.items():
                if len(fts) >= BEACON_MIN_SAMPLES:
                    cv, _, mean_iv = _cv(fts)
                    if cv is not None and mean_iv is not None:
                        cand = {"path": path, "cv": round(cv, 4), "n": len(fts), "mean_interval": round(mean_iv, 3)}
                        if beacon is None or cand["cv"] < beacon["cv"]:
                            beacon = cand

            all_cv, all_n_iv, _ = _cv(ts)
            snap[ip] = {
                "n": len(ev),
                "n_401": sum(1 for e in ev if e[1] == 401),
                "n_408": sum(1 for e in ev if e[1] == 408),
                "n_404": sum(1 for e in ev if e[1] == 404),
                "n_err": sum(1 for e in ev if e[1] >= 400),
                "unique_paths": len(paths),
                "unique_404_paths": len(p404),
                "paths": sorted(paths),
                "total_bytes": total_b,
                "avg_bytes": round(total_b / len(ev), 1),
                "peak_5s": _peak_in_span(ts, 5.0),
                "first_t": ts[0],
                "last_t": ts[-1],
                "sens_hits": len(sens),
                "sens_avg_bytes": round(sum(e[3] for e in sens) / len(sens), 1) if sens else 0.0,
                "beacon": beacon,
                "all_req_cv": None if all_cv is None else round(all_cv, 4),
                "all_req_cv_intervals": all_n_iv,
            }
        return snap
