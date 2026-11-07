"""10 dk temiz Locust. Başlangıç/bitiş zamanı gerçek duvar saatinden ölçülür.
Kullanım: python locust_clean_10min.py <etiket>   (örn. prefix | postfix)
"""
import sys, json, time
from lab import *

label = sys.argv[1] if len(sys.argv) > 1 else "run"
DUR = 600
reset_state()
time.sleep(5)
pre_ids = {c["cycle_id"] for c in get_cycles()}
t0 = time.time()
log(f"BASLANGIC t0={t0:.3f} ({datetime.fromtimestamp(t0).isoformat()})")
seen = {}
while time.time() - t0 < DUR:
    for c in get_cycles():
        if c["cycle_id"] not in pre_ids and c["cycle_id"] not in seen:
            seen[c["cycle_id"]] = c
    time.sleep(4)
t1 = time.time()
time.sleep(35)  # son döngülerin bitmesi için (bitiş zamanından sonra gelenler 'late' etiketlenir)
for c in get_cycles():
    if c["cycle_id"] not in pre_ids and c["cycle_id"] not in seen:
        seen[c["cycle_id"]] = c
log(f"BITIS t1={t1:.3f}; olculen sure={t1 - t0:.1f}s")

rows = fetch_log(t0, t1)
feats = ip_features(rows)
cycles = []
for cid in sorted(seen):
    c = seen[cid]
    d = c.get("diagnostician_step", {}).get("details", {})
    r = c.get("responder_step", {}).get("details", {})
    cycles.append({
        "cycle_id": cid, "ts": c["timestamp"], "rel_s": round(c["timestamp"] - t0, 1),
        "is_routine": c.get("is_routine"), "threat_detected": c.get("threat_detected"),
        "threat_type": c.get("threat_type"), "target_ip": d.get("target_ip"),
        "candidate_action": d.get("candidate_action"), "verdict": r.get("verdict"),
        "approved_action": r.get("approved_action"), "dur_ms": c.get("total_duration_ms"),
        "executor": c.get("executor_step", {}).get("summary"),
        "obs_reason": c.get("observer_step", {}).get("details", {}).get("reason"),
    })
false_alarms = [c for c in cycles if c["threat_detected"]]
blocked_cycles = [c for c in cycles if c["executor"] and "Kural uygulandı" in c["executor"]]
out = {"label": label, "t0": t0, "t1": t1, "measured_duration_s": round(t1 - t0, 2),
       "t0_iso": datetime.fromtimestamp(t0).isoformat(), "t1_iso": datetime.fromtimestamp(t1).isoformat(),
       "n_log_rows": len(rows), "mean_rps": round(len(rows) / (t1 - t0), 2),
       "n_cycles": len(cycles), "n_false_alarm_cycles(threat_detected)": len(false_alarms),
       "n_cycles_with_enforced_rule": len(blocked_cycles),
       "blocklist_at_end": blocklist_ips(), "cycles": cycles, "ip_features": feats,
       "windows_3s": window_stats(rows, t0, t1)}
fn = rf"C:\Users\Yasir\Projelerim\bitirme_projesi\scratch\locust_clean_{label}.json"
json.dump(out, open(fn, "w", encoding="utf-8"), indent=1, ensure_ascii=False)
log(f"yazildi {fn}; cycles={len(cycles)} false_alarm={len(false_alarms)} enforced={len(blocked_cycles)}")
