"""
Davranış Kanıt ve İstemci Telemetri Motoru (IP Başına Kayan Pencere):

Rol ve Entegrasyon:
  - 3 saniyelik sabit log pencereleri kısa süren saldırıları (örn. 3.5 sn dizin taraması) bölebildiği
    için bu modül, her istemci IP'si için BEHAVIOR_WINDOW_SECONDS (varsayılan 30 sn) boyunca
    kümülatif olayları (istek, durum kodu, yol, bayt, zaman aralığı) kayan tamponda tutar.
  - LLM 1 (Analist) ve LLM 2 (Müfettiş) ajanlarının promptlarına doğrudan beslenen zengin
    istemci telemetri tablosunu (format_telemetry_table) ve ön analiz bulgularını üretir.
  - Model halüsinasyonlarını önlemek için matematiksel kesinlikte istatistiksel kanıtlar (CV varyasyon
    katsayısı, 5 saniyelik tepe hız, 401/404 oranları) sağlar.

İstemci Başına Kural Tanımları:
  - BRUTEFORCE : Tek kaynaktan kısa sürede eşik üstü 401 ve isteklerin çoğunluğu yetki hatası.
  - SCANNING   : Tek kaynaktan çok sayıda farklı yola 404 ve isteklerin çoğunluğu bulunamadı hatası.
  - MALWARE    : (a) Sabit aralıklı C2 beaconing (düşük jitter / düşük CV, yeterli örnek)
                 (b) Hassas uç noktaya erişip olağan dışı büyük boyutlu yanıt çekme (exfiltration).
  - DOS        : Tek kaynağın 5 sn içindeki istek sayısı çok yüksek VE toplam trafikteki payı baskın.
  - FLASH_CROWD: (Tehdit değil) Yüksek toplam hız + çok sayıda tekil istemci + dengeli dağılım + sıfır hata.
"""
import time
from collections import deque
from typing import Dict, List, Optional, Tuple

from agents.config import (
    ALLOWLIST, SENSITIVE_ENDPOINTS, BEHAVIOR_WINDOW_SECONDS,
    WINDOW_SIZE_SECONDS, SEQ_LEN, NUM_FEATURES,
    BF_MIN_401, BF_MIN_401_RATIO,
    SCAN_MIN_UNIQUE_404_PATHS, SCAN_MIN_404_RATIO,
    DOS_MIN_REQ_5S, DOS_MIN_SHARE,
    BEACON_MIN_SAMPLES, BEACON_MAX_CV, BEACON_MIN_MEAN_INTERVAL, BEACON_MAX_MEAN_INTERVAL,
    EXFIL_MIN_SENSITIVE_HITS, EXFIL_MIN_AVG_BYTES,
    FC_MIN_TOTAL_REQ_5S, FC_MIN_SOURCES, FC_MAX_TOP_SHARE, FC_MAX_ERROR_RATE,
)
import numpy as np
from agents.ml.features import (
    extract_step_features,
    build_temporal_sequence,
)

PROTECTED_NAMES = {"cyber-simulation-v2", "simulation", "gateway", "nginx-gateway"}


def is_protected(ip: str) -> bool:
    return ip in ALLOWLIST or ip in PROTECTED_NAMES


def _peak_in_span(ts: List[float], span: float) -> int:
    """ts sıralı; herhangi bir `span` saniyelik aralıktaki en yüksek istek sayısı."""
    best = 0
    j = 0
    for i in range(len(ts)):
        while ts[i] - ts[j] > span:
            j += 1
        best = max(best, i - j + 1)
    return best


def _cv(ts: List[float]) -> Tuple[Optional[float], int, Optional[float]]:
    """(cv, aralık_sayısı, ortalama_aralık). Ölçülemiyorsa cv=None (varsayılan 1.0 UYDURULMAZ)."""
    iv = [b - a for a, b in zip(ts, ts[1:]) if b - a > 0.001]
    if len(iv) < 3:
        return None, len(iv), None
    m = sum(iv) / len(iv)
    sd = (sum((x - m) ** 2 for x in iv) / len(iv)) ** 0.5
    return (sd / m if m > 0 else None), len(iv), m


def _is_sensitive(path: str) -> bool:
    return any(path == s or path.startswith(s.rstrip("/") + "/") for s in SENSITIVE_ENDPOINTS)


class BehaviorTracker:
    def __init__(self, window_s: float = BEHAVIOR_WINDOW_SECONDS):
        self.window_s = window_s
        # ip -> deque[(t, status, base_path, bytes)]
        self.events: Dict[str, deque] = {}
        # ip -> list of dicts for the current window step
        self.current_window_reqs: Dict[str, List[dict]] = {}
        # ip -> deque[np.ndarray] of up to SEQ_LEN 24-dim feature vectors
        self.step_vectors: Dict[str, deque] = {}

    def reset(self):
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
        latency: float = 0.01
    ):
        self.events.setdefault(ip, deque()).append((t, status, base_path, nbytes))
        self.current_window_reqs.setdefault(ip, []).append({
            "t": t,
            "status": status,
            "base_path": base_path,
            "bytes_sent": nbytes,
            "uri": full_uri or base_path,
            "method": method,
            "request_time": latency
        })

    def commit_window_step(self, duration: float = float(WINDOW_SIZE_SECONDS), global_total: int = 1, global_unique_ips: int = 1):
        """
        Mevcut pencerede biriken isteklerden her aktif IP için 24 boyutlu öznitelik vektörü
        çıkarır ve IP'nin kayan zaman dizisi tamponuna (step_vectors) ekler.
        """
        for ip, reqs in self.current_window_reqs.items():
            if reqs:
                vec = extract_step_features(
                    reqs,
                    duration=duration,
                    global_total_reqs=max(global_total, 1),
                    global_unique_ips=max(global_unique_ips, 1)
                )
                self.step_vectors.setdefault(ip, deque(maxlen=SEQ_LEN)).append(vec)
        self.current_window_reqs.clear()

    def get_ip_sequence(self, ip: str) -> np.ndarray:
        """
        Hedef IP için CyberHybridNet modelinin beklediği (SEQ_LEN=8, NUM_FEATURES=24)
        zamansal tensör sekansını üretir.
        """
        if ip in self.step_vectors and len(self.step_vectors[ip]) > 0:
            return build_temporal_sequence(list(self.step_vectors[ip]), target_len=SEQ_LEN)
        if ip in self.current_window_reqs and self.current_window_reqs[ip]:
            vec = extract_step_features(self.current_window_reqs[ip])
            return build_temporal_sequence([vec], target_len=SEQ_LEN)
        return np.zeros((SEQ_LEN, NUM_FEATURES), dtype=np.float32)

    def evict(self, now: float):
        cutoff = now - self.window_s
        for ip in list(self.events.keys()):
            dq = self.events[ip]
            while dq and dq[0][0] < cutoff:
                dq.popleft()
            if not dq:
                del self.events[ip]

    def global_peak_5s(self) -> int:
        """Tüm kaynakların birleşik zaman çizgisinde herhangi bir 5 sn içindeki en yüksek istek sayısı."""
        ts = sorted(e[0] for dq in self.events.values() for e in dq)
        return _peak_in_span(ts, 5.0)

    def snapshot(self) -> Dict[str, dict]:
        snap: Dict[str, dict] = {}
        for ip, dq in self.events.items():
            ev = sorted(dq, key=lambda e: e[0])
            ts = [e[0] for e in ev]
            paths = {e[2] for e in ev}
            p404 = {e[2] for e in ev if e[1] == 404}
            total_b = sum(e[3] for e in ev)
            sens = [e for e in ev if _is_sensitive(e[2])]
            # (kaynak, yol) akışı başına periyodiklik
            flows: Dict[str, List[float]] = {}
            for e in ev:
                flows.setdefault(e[2], []).append(e[0])
            beacon = None
            for path, fts in flows.items():
                if len(fts) >= BEACON_MIN_SAMPLES:
                    cv, n_iv, mean_iv = _cv(fts)
                    if cv is not None and mean_iv is not None:
                        cand = {"path": path, "cv": round(cv, 4), "n": len(fts), "mean_interval": round(mean_iv, 3)}
                        if beacon is None or cand["cv"] < beacon["cv"]:
                            beacon = cand
            all_cv, all_n_iv, all_mean = _cv(ts)
            snap[ip] = {
                "n": len(ev),
                "n_401": sum(1 for e in ev if e[1] == 401),
                "n_403": sum(1 for e in ev if e[1] == 403),
                "n_404": sum(1 for e in ev if e[1] == 404),
                "n_err": sum(1 for e in ev if e[1] >= 400),
                "unique_paths": len(paths),
                "unique_404_paths": len(p404),
                "paths": sorted(list(paths)),
                "total_bytes": total_b,
                "avg_bytes": round(total_b / len(ev), 1),
                "peak_5s": _peak_in_span(ts, 5.0),
                "first_t": ts[0], "last_t": ts[-1],
                "sens_hits": len(sens),
                "sens_avg_bytes": round(sum(e[3] for e in sens) / len(sens), 1) if sens else 0.0,
                "beacon": beacon,                       # en düşük CV'li uygun akış (yoksa None)
                "all_req_cv": None if all_cv is None else round(all_cv, 4),   # IP'nin tüm istekleri
                "all_req_cv_intervals": all_n_iv,
            }
        return snap


def format_telemetry_table(
    snap: Dict[str, dict],
    total_rps: Optional[float] = None,
    baseline_rps: Optional[float] = None
) -> str:
    """
    Son 30 saniyelik kayan penceredeki TÜM aktif istemcileri Markdown tablosu olarak formatlar.
    Bağlam göstergeleri: toplam RPS, tekil IP sayısı, referans taban çizgisi (baseline) ve her istemcinin trafik payı.
    """
    if not snap:
        return "*(Son 30 saniyede kayıtlı aktif istemci trafiği yok)*"

    total_requests = sum(d.get("n", 0) for d in snap.values())
    unique_ips = len(snap)

    if total_rps is None:
        total_rps = round(total_requests / 30.0, 1)

    if baseline_rps is not None and baseline_rps > 0:
        ratio = round(total_rps / baseline_rps, 1)
        summary_line = (
            f"**Trafik Göstergeleri:** Toplam: {total_rps:.1f} req/s | Tekil İstemci: {unique_ips} | "
            f"Referans Taban Çizgisi: {baseline_rps:.1f} req/s | Taban Çizgisine Oran: {ratio}x"
        )
    else:
        summary_line = (
            f"**Trafik Göstergeleri:** Toplam: {total_rps:.1f} req/s | Tekil İstemci: {unique_ips} | "
            f"Referans Taban Çizgisi: henüz yok (yetersiz veri)"
        )

    lines = [
        summary_line,
        "",
        "| İstemci IP | İstek (30s) | Pay % | 200 OK | 401 Hata | 404 Hata | 5s Zirve | Ort. Yanıt | CV (Aralık) | Erişilen Uç Noktalar | Altyapı/İstemci |",
        "|:---|---:|---:|---:|---:|---:|---:|---:|---:|:---|:---|"
    ]
    # 5 saniyelik tepe istek ve toplam istek sayısına göre azalan sırala
    sorted_ips = sorted(snap.items(), key=lambda x: (x[1].get("peak_5s", 0), x[1].get("n", 0)), reverse=True)

    for ip, d in sorted_ips:
        n = d.get("n", 0)
        share_pct = (n / total_requests * 100) if total_requests > 0 else 0.0
        n_401 = d.get("n_401", 0)
        n_404 = d.get("n_404", 0)
        n_err = d.get("n_err", 0)
        n_200 = max(0, n - n_err)
        peak_5s = d.get("peak_5s", 0)
        avg_b = d.get("avg_bytes", 0.0)

        beacon = d.get("beacon")
        if beacon:
            cv_str = f"{beacon['cv']:.3f} ({beacon['path']})"
        elif d.get("all_req_cv") is not None:
            cv_str = f"{d['all_req_cv']:.3f}"
        else:
            cv_str = "-"

        paths = d.get("paths", []) or []
        if paths:
            paths_sample = list(paths)[:3]
            paths_str = ", ".join(paths_sample)
            if len(paths) > 3:
                paths_str += f" (+{len(paths)-3})"
        else:
            paths_str = "-"

        status_tag = "Korumalı Altyapı" if is_protected(ip) else "İstemci"

        lines.append(
            f"| `{ip}` | {n} | %{share_pct:.1f} | {n_200} | {n_401} | {n_404} | {peak_5s} | {avg_b:.0f} B | {cv_str} | {paths_str} | {status_tag} |"
        )

    return "\n".join(lines)


def classify(snap: Dict[str, dict], global_peak_5s: int) -> dict:
    """Kayan pencere özetinden bulgu listesi + küresel etiket üretir."""
    total = sum(d["n"] for d in snap.values())
    total_peak_5s = global_peak_5s
    n_err = sum(d["n_err"] for d in snap.values())
    top_share = max((d["n"] / total for d in snap.values()), default=0.0) if total else 0.0
    findings: List[dict] = []

    for ip, d in snap.items():
        if is_protected(ip):
            continue
        share = d["n"] / total if total else 0.0
        # MALWARE (a) beaconing
        b = d["beacon"]
        if b and b["cv"] < BEACON_MAX_CV and BEACON_MIN_MEAN_INTERVAL <= b["mean_interval"] <= BEACON_MAX_MEAN_INTERVAL:
            findings.append({
                "threat_type": "MALWARE", "ip": ip, "rule": "beaconing",
                "evidence": f"{ip}: '{b['path']}' akışında {b['n']} istek, CV={b['cv']} (<{BEACON_MAX_CV}), ort. aralık {b['mean_interval']}s",
            })
            continue
        # MALWARE (b) exfiltration
        if d["sens_hits"] >= EXFIL_MIN_SENSITIVE_HITS and d["sens_avg_bytes"] >= EXFIL_MIN_AVG_BYTES:
            findings.append({
                "threat_type": "MALWARE", "ip": ip, "rule": "exfiltration",
                "evidence": f"{ip}: hassas uç noktaya {d['sens_hits']} erişim, ort. {d['sens_avg_bytes']} B/yanıt (>= {EXFIL_MIN_AVG_BYTES})",
            })
            continue
        # BRUTEFORCE
        if d["n_401"] >= BF_MIN_401 and d["n_401"] / d["n"] >= BF_MIN_401_RATIO:
            findings.append({
                "threat_type": "BRUTEFORCE", "ip": ip, "rule": "auth_failures",
                "evidence": f"{ip}: {d['n_401']} adet 401 / {d['n']} istek (oran %{int(100 * d['n_401'] / d['n'])})",
            })
            continue
        # SCANNING
        if d["unique_404_paths"] >= SCAN_MIN_UNIQUE_404_PATHS and d["n_404"] / d["n"] >= SCAN_MIN_404_RATIO:
            findings.append({
                "threat_type": "SCANNING", "ip": ip, "rule": "unique_404_paths",
                "evidence": f"{ip}: {d['unique_404_paths']} farklı yola 404, {d['n_404']}/{d['n']} istek 404",
            })
            continue
        # DOS
        if d["peak_5s"] >= DOS_MIN_REQ_5S and share >= DOS_MIN_SHARE:
            findings.append({
                "threat_type": "DOS", "ip": ip, "rule": "single_source_volume",
                "evidence": f"{ip}: 5 sn'de {d['peak_5s']} istek (>= {DOS_MIN_REQ_5S}), toplam trafiğin %{int(share * 100)}'i",
            })
            continue

    flash = None
    if (not findings and total_peak_5s >= FC_MIN_TOTAL_REQ_5S and len(snap) >= FC_MIN_SOURCES
            and top_share <= FC_MAX_TOP_SHARE and (n_err / total if total else 1.0) <= FC_MAX_ERROR_RATE):
        flash = (f"{len(snap)} tekil kaynak, 5 sn tepe toplam {total_peak_5s} istek, "
                 f"en büyük kaynak payı %{int(top_share * 100)}, hata oranı %{int(100 * n_err / total)}")

    order = {"MALWARE": 0, "BRUTEFORCE": 1, "SCANNING": 2, "DOS": 3}
    findings.sort(key=lambda f: order.get(f["threat_type"], 9))
    return {
        "findings": findings,
        "flash_crowd": flash,
        "global": {"total": total, "unique_sources": len(snap), "top_share": round(top_share, 3),
                   "total_peak_5s": total_peak_5s, "error_rate": round(n_err / total, 3) if total else 0.0},
    }
