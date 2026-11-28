"""
agents.ml.features
~~~~~~~~~~~~~~~~~~
Siber Tehdit ve Ağ Akış Öznitelik Çıkarım Motoru (Feature Extraction Engine):

Bu modül, Ağ Geçidi erişim telemetrisi ve istemcinin kayan zaman penceresinden
24 boyutlu istatistiksel ve imza tabanlı öznitelik vektörlerini çıkarır.

Öznitelik Boyutu: NUM_FEATURES = 24
Zaman Dizisi Boyutu: SEQ_LEN = 8 (Her istemci için 8 x 3s = 24 sn sekans)
"""

import math
import re
import urllib.parse
from typing import List, Dict, Optional
import numpy as np
from agents.config import (
    SEQ_LEN,
    NUM_FEATURES,
    BEACON_MAX_CV,
    BEACON_MIN_MEAN_INTERVAL,
    BEACON_MAX_MEAN_INTERVAL,
)

FEATURE_NAMES = [
    "req_rate",               # 0: İstek hızı (req/s)
    "peak_5s",                # 1: 5 saniyelik kayan penceredeki azami istek sayısı
    "inter_arrival_mean",     # 2: İstekler arası ortalama zaman aralığı (s)
    "inter_arrival_std",      # 3: İstek aralığı standart sapması
    "cv",                     # 4: Varyasyon katsayısı (std / mean) — kayan 24s bellek üzerinden
    "beacon_score",           # 5: Periyodiklik / C2 Beaconing skoru (1 - CV)
    "post_ratio",             # 6: POST metodu oranı
    "status_2xx_ratio",       # 7: HTTP 2xx başarılı yanıt oranı
    "status_401_ratio",       # 8: HTTP 401 yetki hatası oranı (brute force)
    "status_408_ratio",       # 9: HTTP 408 timeout oranı (Slowloris soket tüketimi)
    "status_404_ratio",       # 10: HTTP 404 bulunamadı oranı (dizin/keşif taraması)
    "status_5xx_ratio",       # 11: HTTP 5xx sunucu hatası oranı (DoS aşırı yük)
    "unique_paths_ratio",     # 12: Tekil yol / toplam istek oranı
    "unique_404_ratio",       # 13: Tekil 404 yol oranı
    "avg_bytes_sent",         # 14: İstek başına ortalama yanıt boyutu (bayt)
    "sens_hits_norm",         # 15: Hassas uç noktalara erişim sayısı (normalize)
    "avg_latency",            # 16: Ortalama istek işleme süresi (saniye)
    "global_ip_share",        # 17: Toplam küresel trafikteki payı (0.0 - 1.0)
    "unique_sources_norm",    # 18: Küresel tekil istemci sayısı (normalize)
    "uri_entropy_avg",        # 19: Ortalama URI Shannon Entropisi
    "sqli_score_max",         # 20: SQL Injection imza yoğunluğu (0.0 - 1.0)
    "xss_score_max",          # 21: Cross-Site Scripting (XSS) imza skoru (0.0 - 1.0)
    "traversal_score_max",    # 22: Path Traversal / LFI imza skoru (0.0 - 1.0)
    "special_char_ratio_avg"  # 23: URI özel karakter yoğunluğu oranı
]

SENSITIVE_PREFIXES = (
    "/orders/export", "/export", "/internal", "/actuator", "/admin/backup.sql",
    "/database.sql", "/dump.sql", "/.env", "/.git", "/wp-config", "/swagger",
    "/v2/api-docs", "/server-status"
)

SQLI_PATTERNS = [
    re.compile(r"(\bUNION\b.*\bSELECT\b)", re.IGNORECASE),
    re.compile(r"('\s*OR\s*'?\d+'?\s*=\s*'?\d+)", re.IGNORECASE),
    re.compile(r"('\s*OR\s*'[^']+'\s*=\s*'[^']+')", re.IGNORECASE),
    re.compile(r"(\bWAITFOR\s+DELAY\b)", re.IGNORECASE),
    re.compile(r"(--\s|--$|'--|/\*|\*/)", re.IGNORECASE),
    re.compile(r"(\bSELECT\b.*\bFROM\b)", re.IGNORECASE),
    re.compile(r"(\bCASE\s+WHEN\b)", re.IGNORECASE),
    re.compile(r"(\bDROP\s+TABLE\b|\bINSERT\s+INTO\b)", re.IGNORECASE),
]

XSS_PATTERNS = [
    re.compile(r"(<script[^>]*>)", re.IGNORECASE),
    re.compile(r"(javascript\s*:)", re.IGNORECASE),
    re.compile(r"(onerror\s*=)", re.IGNORECASE),
    re.compile(r"(onload\s*=)", re.IGNORECASE),
    re.compile(r"(document\.cookie)", re.IGNORECASE),
    re.compile(r"(alert\s*\(|eval\s*\()", re.IGNORECASE),
    re.compile(r"(<img[^>]+src=[^>]+>)", re.IGNORECASE),
    re.compile(r"(<svg[^>]*>)", re.IGNORECASE),
]

TRAVERSAL_PATTERNS = [
    re.compile(r"(\.\./|\.\.\\)", re.IGNORECASE),
    re.compile(r"(%2e%2e%2f|%2e%2e/|\.\.%2f)", re.IGNORECASE),
    re.compile(r"(%252e%252e)", re.IGNORECASE),
    re.compile(r"(/etc/passwd|/etc/shadow|/etc/hosts)", re.IGNORECASE),
    re.compile(r"(windows/win\.ini|boot\.ini)", re.IGNORECASE),
    re.compile(r"(\.\.//\.\.//)", re.IGNORECASE),
]


def compute_shannon_entropy(s: str) -> float:
    """Karakter dizisinin Shannon Bilgi Entropisini hesaplar (H)."""
    if not s:
        return 0.0
    prob_map: Dict[str, int] = {}
    for char in s:
        prob_map[char] = prob_map.get(char, 0) + 1
    length = len(s)
    entropy = 0.0
    for count in prob_map.values():
        p = count / length
        entropy -= p * math.log2(p)
    return float(round(entropy, 4))


def sqli_signature_score(uri: str) -> float:
    """URI veya gövde içerisindeki SQL Injection kalıplarını puanlar (0.0 - 1.0)."""
    if not uri:
        return 0.0
    try:
        decoded_uri = urllib.parse.unquote_plus(uri)
    except Exception:
        decoded_uri = uri
    score = 0.0
    for pat in SQLI_PATTERNS:
        if pat.search(uri) or pat.search(decoded_uri):
            score += 0.35
    return min(float(round(score, 3)), 1.0)


def xss_signature_score(uri: str) -> float:
    """URI veya gövde içerisindeki XSS kalıplarını puanlar (0.0 - 1.0)."""
    if not uri:
        return 0.0
    try:
        decoded_uri = urllib.parse.unquote_plus(uri)
    except Exception:
        decoded_uri = uri
    score = 0.0
    for pat in XSS_PATTERNS:
        if pat.search(uri) or pat.search(decoded_uri):
            score += 0.40
    return min(float(round(score, 3)), 1.0)


def path_traversal_score(uri: str) -> float:
    """URI veya gövde içerisindeki Path Traversal / LFI kalıplarını puanlar (0.0 - 1.0)."""
    if not uri:
        return 0.0
    try:
        decoded_uri = urllib.parse.unquote_plus(uri)
    except Exception:
        decoded_uri = uri
    score = 0.0
    for pat in TRAVERSAL_PATTERNS:
        if pat.search(uri) or pat.search(decoded_uri):
            score += 0.45
    return min(float(round(score, 3)), 1.0)


def special_char_ratio(uri: str) -> float:
    """URL içindeki özel / alfanümerik olmayan karakter oranını hesaplar."""
    if not uri:
        return 0.0
    special_chars = sum(1 for c in uri if not c.isalnum() and c not in ("/", "-", "_", "."))
    return float(round(special_chars / len(uri), 4))


def is_sensitive_path(path: str) -> bool:
    return any(path.startswith(prefix) for prefix in SENSITIVE_PREFIXES)


def _compute_timing_stats(timestamps: List[float], req_rate: float) -> tuple[float, float, float, float]:
    """
    Zaman damgalarından (mean_iv, std_iv, cv, beacon_score) döndürür.
    4+ aralık varsa periyodik C2 beaconing skoru (1 - CV) hesaplanır.
    """
    intervals = [b - a for a, b in zip(timestamps, timestamps[1:]) if b - a > 0.0005]
    if len(intervals) >= 3:
        mean_iv = sum(intervals) / len(intervals)
        std_iv = math.sqrt(sum((x - mean_iv) ** 2 for x in intervals) / len(intervals))
        cv = min((std_iv / mean_iv) if mean_iv > 0 else 0.0, 2.0)
    else:
        mean_iv = 1.0 / max(req_rate, 1e-3)
        std_iv = 0.0
        cv = 0.0

    beacon_score = 0.0
    if (
        len(intervals) >= 4
        and cv < BEACON_MAX_CV
        and BEACON_MIN_MEAN_INTERVAL <= mean_iv <= BEACON_MAX_MEAN_INTERVAL
    ):
        beacon_score = max(0.0, min(1.0, 1.0 - cv))

    return mean_iv, std_iv, cv, beacon_score


def extract_step_features(
    reqs: List[dict],
    duration: float = 3.0,
    global_total_reqs: int = 1,
    global_unique_ips: int = 1,
    rolling_timestamps: Optional[List[float]] = None,
) -> np.ndarray:
    """
    Belirli bir zaman adımındaki (3 sn) tekil istemci isteklerinden 24 boyutlu
    öznitelik vektörünü çıkarır. `rolling_timestamps` sağlandığında C2 zamanlama
    istikrarı (cv ve beacon_score) 24 saniyelik kayan pencereden hesaplanır.
    """
    vec = np.zeros(NUM_FEATURES, dtype=np.float32)
    n = len(reqs)
    if n == 0:
        return vec

    duration = max(duration, 0.1)
    req_rate = n / duration

    timestamps: List[float] = []
    for r in reqs:
        t = r.get("t") or r.get("msec") or r.get("timestamp") or 0.0
        try:
            timestamps.append(float(t))
        except (ValueError, TypeError):
            pass
    timestamps.sort()

    peak_source = sorted(rolling_timestamps) if rolling_timestamps and len(rolling_timestamps) >= len(timestamps) else timestamps
    peak_5s = 0
    j = 0
    for i in range(len(peak_source)):
        while peak_source[i] - peak_source[j] > 5.0:
            j += 1
        peak_5s = max(peak_5s, i - j + 1)

    timing_source = sorted(rolling_timestamps) if rolling_timestamps and len(rolling_timestamps) >= 5 else timestamps
    mean_iv, std_iv, cv, beacon_score = _compute_timing_stats(timing_source, req_rate)

    post_count = 0
    status_2xx = 0
    status_401 = 0
    status_408 = 0
    status_404 = 0
    status_5xx = 0
    total_bytes = 0
    total_latency = 0.0
    sens_hits = 0

    unique_paths = set()
    unique_404_paths = set()
    entropies = []
    sqli_scores = []
    xss_scores = []
    traversal_scores = []
    special_ratios = []

    for r in reqs:
        method = str(r.get("method") or r.get("request_method") or "GET").upper()
        if method == "POST":
            post_count += 1

        st = int(r.get("status") or 200)
        if 200 <= st < 300:
            status_2xx += 1
        elif st == 401:
            status_401 += 1
        elif st == 408:
            status_408 += 1
        elif st == 404:
            status_404 += 1
        elif st >= 500:
            status_5xx += 1

        b = int(r.get("bytes_sent") or r.get("body_bytes_sent") or 0)
        total_bytes += b

        lat = float(r.get("request_time") or 0.01)
        total_latency += lat

        uri = str(r.get("uri") or r.get("request_uri") or "/")
        body = str(r.get("request_body") or r.get("body") or "")
        inspect_target = f"{uri} {body}".strip() if body else uri
        base_path = uri.split("?")[0]
        unique_paths.add(base_path)
        if st == 404:
            unique_404_paths.add(base_path)

        if is_sensitive_path(base_path):
            sens_hits += 1

        entropies.append(compute_shannon_entropy(uri))
        sqli_scores.append(sqli_signature_score(inspect_target))
        xss_scores.append(xss_signature_score(inspect_target))
        traversal_scores.append(path_traversal_score(inspect_target))
        special_ratios.append(special_char_ratio(uri))

    global_share = n / max(global_total_reqs, 1)

    vec[0] = float(req_rate)
    vec[1] = float(peak_5s)
    vec[2] = float(mean_iv)
    vec[3] = float(std_iv)
    vec[4] = float(cv)
    vec[5] = float(beacon_score)
    vec[6] = float(post_count / n)
    vec[7] = float(status_2xx / n)
    vec[8] = float(status_401 / n)
    vec[9] = float(status_408 / n)
    vec[10] = float(status_404 / n)
    vec[11] = float(status_5xx / n)
    vec[12] = float(len(unique_paths) / n)
    vec[13] = float(len(unique_404_paths) / max(len(unique_paths), 1))
    vec[14] = float(total_bytes / n)
    vec[15] = float(min(sens_hits / 5.0, 1.0))
    vec[16] = float(total_latency / n)
    vec[17] = float(global_share)
    vec[18] = float(min(global_unique_ips / 50.0, 1.0))
    vec[19] = float(sum(entropies) / len(entropies)) if entropies else 0.0
    vec[20] = float(max(sqli_scores)) if sqli_scores else 0.0
    vec[21] = float(max(xss_scores)) if xss_scores else 0.0
    vec[22] = float(max(traversal_scores)) if traversal_scores else 0.0
    vec[23] = float(sum(special_ratios) / len(special_ratios)) if special_ratios else 0.0

    return vec


def build_temporal_sequence(step_vectors: List[np.ndarray], target_len: int = SEQ_LEN) -> np.ndarray:
    """
    Zaman adımlarındaki öznitelikleri (target_len, NUM_FEATURES) matrisine dönüştürür.
    Yetersiz adım varsa en erken gözlenen adımı geriye doğru yayar (edge-padding).
    """
    out = np.zeros((target_len, NUM_FEATURES), dtype=np.float32)
    if not step_vectors:
        return out
    cur_len = len(step_vectors)
    if cur_len >= target_len:
        selected = step_vectors[-target_len:]
        for i, vec in enumerate(selected):
            out[i] = vec
    else:
        pad = target_len - cur_len
        for i in range(pad):
            out[i] = step_vectors[0]
        for i, vec in enumerate(step_vectors):
            out[pad + i] = vec
    return out
