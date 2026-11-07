"""Ortak test yardımcıları (RAPOR_V2 için). Yalnızca ham veri üretir; yorum katmaz."""
import json, math, subprocess, time, urllib.request, statistics
from datetime import datetime

API = "http://localhost:8000"
LOG_IN_CONTAINER = "/var/log/nginx/access.json.log"
BLOCKLIST_HOST = r"C:\Users\Yasir\Projelerim\bitirme_projesi\gateway\conf.d\blocklist.conf"
RATELIMIT_HOST = r"C:\Users\Yasir\Projelerim\bitirme_projesi\gateway\conf.d\ratelimit.conf"


def log(msg):
    print(f"[{datetime.now().strftime('%H:%M:%S')}] {msg}", flush=True)


def api_get(path, timeout=8):
    with urllib.request.urlopen(f"{API}{path}", timeout=timeout) as r:
        return json.loads(r.read().decode())


def get_cycles():
    try:
        return api_get("/api/dashboard/cycles").get("cycles", [])
    except Exception as e:
        log(f"cycles hata: {e}")
        return []


def reset_state():
    """Blocklist + ratelimit dosyalarını temizle, nginx reload, attacker ağa bağla, observer state sıfırla."""
    with open(BLOCKLIST_HOST, "w", encoding="utf-8") as f:
        f.write("# Dynamic IP Blocklist managed autonomously by Defense Agent\n# Format: deny <IP_ADDRESS>;\n")
    with open(RATELIMIT_HOST, "w", encoding="utf-8") as f:
        f.write("# Dynamic IP Rate Limit list managed autonomously by Defense Agent\n# Format: <IP> 1;\n")
    subprocess.run(["docker", "exec", "nginx-gateway", "nginx", "-s", "reload"], capture_output=True, timeout=10)
    subprocess.run(["docker", "network", "connect", "app-net", "attacker-container"], capture_output=True, timeout=10)
    req = urllib.request.Request(f"{API}/api/simulation/reset", data=b"", method="POST")
    urllib.request.urlopen(req, timeout=8).read()


def blocklist_ips():
    try:
        txt = open(BLOCKLIST_HOST, encoding="utf-8").read()
    except Exception:
        return []
    return [l.split()[1].rstrip(";") for l in txt.splitlines() if l.strip().startswith("deny ")]


def fetch_log(t0, t1):
    """nginx access log'unun [t0,t1] aralığını (msec) ham olarak döndürür."""
    out = subprocess.run(["docker", "exec", "nginx-gateway", "sh", "-c", f"tail -n 20000 {LOG_IN_CONTAINER}"],
                         capture_output=True, timeout=60, encoding="utf-8", errors="replace").stdout
    rows = []
    for line in out.splitlines():
        try:
            r = json.loads(line)
            m = float(r["msec"])
        except Exception:
            continue
        if t0 <= m <= t1:
            r["_t"] = m
            xff = r.get("x_forwarded_for") or ""
            r["_ip"] = xff.split(",")[0].strip() if xff and xff != "-" else r.get("remote_addr")
            rows.append(r)
    return rows


def cv_of(ts):
    ts = sorted(ts)
    iv = [b - a for a, b in zip(ts, ts[1:]) if b - a > 0.001]
    if len(iv) < 3:
        return None, len(iv), None
    m = sum(iv) / len(iv)
    sd = (sum((x - m) ** 2 for x in iv) / len(iv)) ** 0.5
    return (sd / m if m > 0 else None), len(iv), m


def ip_features(rows):
    """IP başına ham özellikler (tüm aralık üzerinden)."""
    by = {}
    for r in rows:
        by.setdefault(r["_ip"], []).append(r)
    res = {}
    tot = len(rows)
    for ip, rs in by.items():
        ts = [r["_t"] for r in rs]
        cv, n_iv, mean_iv = cv_of(ts)
        st = [int(r["status"]) for r in rs]
        dur = (max(ts) - min(ts)) if len(ts) > 1 else 0.0
        res[ip] = {
            "n": len(rs), "share": round(len(rs) / tot, 3) if tot else 0,
            "first": min(ts), "last": max(ts), "span_s": round(dur, 2),
            "rps_over_span": round(len(rs) / dur, 2) if dur > 0 else None,
            "cv": None if cv is None else round(cv, 4), "mean_interval_s": None if mean_iv is None else round(mean_iv, 4),
            "n_401": sum(1 for s in st if s == 401), "n_403": sum(1 for s in st if s == 403),
            "n_404": sum(1 for s in st if s == 404), "n_5xx": sum(1 for s in st if s >= 500),
            "n_2xx": sum(1 for s in st if 200 <= s < 300),
            "unique_paths": len({r["request_uri"].split("?")[0] for r in rs}),
            "unique_404_paths": len({r["request_uri"].split("?")[0] for r in rs if int(r["status"]) == 404}),
            "avg_bytes": round(sum(int(r.get("bytes_sent") or 0) for r in rs) / len(rs), 1),
            "total_bytes": sum(int(r.get("bytes_sent") or 0) for r in rs),
            "remote_addrs": sorted({r.get("remote_addr") for r in rs}),
        }
    return res


def window_stats(rows, t0, t1, w=3.0):
    """3 sn'lik sabit pencerelerde toplam istek ve IP bazlı en yüksek pay."""
    out = []
    t = t0
    while t < t1:
        sub = [r for r in rows if t <= r["_t"] < t + w]
        if sub:
            cnt = {}
            for r in sub:
                cnt[r["_ip"]] = cnt.get(r["_ip"], 0) + 1
            top = max(cnt.items(), key=lambda x: x[1])
            out.append({"t": round(t - t0, 1), "n": len(sub), "rps": round(len(sub) / w, 2), "uniq_ips": len(cnt),
                        "top_ip": top[0], "top_share": round(top[1] / len(sub), 2),
                        "err_rate": round(sum(1 for r in sub if int(r["status"]) >= 400) / len(sub), 2)})
        t += w
    return out
