"""RAPOR_V2 test matrisi: 5 senaryo x 3 koşu, rastgele sıra, koşular arası >= 60 sn, her koşu öncesi tam reset.
Kod bu test sırasında DEĞİŞTİRİLMEZ (dondurulmuş sürüm). Yalnızca ham veri üretir.
"""
import sys, json, random, time, subprocess
from lab import *

OUT = r"C:\Users\Yasir\Projelerim\bitirme_projesi\scratch\eval_v2_results.json"
MIN_GAP_S = 60
POST_OBS_S = 45     # saldırı bitiminden sonra karar için en fazla bekleme

CMDS = {
    "dos": (["python", "attacks.py", "--type", "dos", "--url", "http://gateway", "--duration", "8", "--rps", "60"], "DOS"),
    "bruteforce": (["python", "attacks.py", "--type", "bruteforce", "--url", "http://gateway", "--duration", "8"], "BRUTEFORCE"),
    "scan": (["python", "attacks.py", "--type", "scan", "--url", "http://gateway"], "SCANNING"),
    "malware": (["python", "attacks.py", "--type", "malware", "--url", "http://gateway", "--duration", "10"], "MALWARE"),
    "flash_crowd": (["python", "attacks.py", "--type", "flash_crowd", "--url", "http://gateway", "--duration", "8", "--rps", "25"], "FLASH_CROWD"),
}
ACTIONS_OK = {"block_at_gateway", "isolate"}


def attacker_ip():
    out = subprocess.run(["docker", "inspect", "attacker-container", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}"],
                         capture_output=True, text=True, timeout=10).stdout.split()
    return out[0] if out else None


def cyc_min(c):
    d = c.get("diagnostician_step", {}).get("details", {})
    r = c.get("responder_step", {}).get("details", {})
    x = c.get("executor_step", {}).get("details", {})
    o = c.get("observer_step", {}).get("details", {})
    return {"cycle_id": c["cycle_id"], "ts": c["timestamp"], "is_routine": c.get("is_routine"),
            "threat_detected": c.get("threat_detected"), "threat_type": c.get("threat_type"),
            "target_ip": d.get("target_ip"), "candidate_action": d.get("candidate_action"),
            "evidence_rule": d.get("evidence_rule"), "verdict": r.get("verdict"), "approved_action": r.get("approved_action"),
            "red_line": c.get("red_line_triggered"), "executed_actions": x.get("actions"), "enforced_at": x.get("enforced_at"),
            "isolation": x.get("isolation"), "exec_summary": c.get("executor_step", {}).get("summary"),
            "dur_ms": c.get("total_duration_ms"), "obs_reason": o.get("reason"),
            "target_metrics_observer": o.get("behavior", {}).get("target_metrics"),
            "analyst_llm_opinion": d.get("llm_opinion"), "inspector_llm_opinion": r.get("llm_opinion")}


def run_one(name, idx, order_pos):
    cmd, expected = CMDS[name]
    reset_state()
    time.sleep(6)  # observer reset yerleşsin
    att_ip = attacker_ip() if name in ("dos", "bruteforce", "scan") else ("172.18.0.99" if name == "malware" else None)
    pre_ids = {c["cycle_id"] for c in get_cycles()}
    t0 = time.time()
    log(f"[{order_pos}] {name}#{idx} BASLADI (beklenen={expected}, saldirgan={att_ip})")
    block_first_seen = {}
    proc = subprocess.Popen(["docker", "exec", "attacker-container"] + cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            text=True, encoding="utf-8", errors="replace")
    seen = {}
    t_attack_end = None
    last_new = time.time()
    while True:
        now = time.time()
        for ip in blocklist_ips():
            block_first_seen.setdefault(ip, now - t0)
        for c in get_cycles():
            if c["cycle_id"] not in pre_ids and c["cycle_id"] not in seen:
                seen[c["cycle_id"]] = c
                last_new = now
        if t_attack_end is None and proc.poll() is not None:
            t_attack_end = time.time()
        if t_attack_end is not None:
            quiet = now - last_new
            if now - t_attack_end > POST_OBS_S or (now - t_attack_end > 20 and quiet > 12 and not api_get("/api/dashboard/cycles").get("is_agent_busy")):
                break
        time.sleep(1.0)
    out_txt = proc.stdout.read() if proc.stdout else ""
    t_end_obs = time.time()
    attack_wall = round(t_attack_end - t0, 2)

    rows = fetch_log(t0 - 1, t_end_obs)
    feats = ip_features(rows)
    ts_file = rf"C:\Users\Yasir\Projelerim\bitirme_projesi\scratch\evalts_{name}_{idx}.json"
    if name == "flash_crowd":
        fc_ips = sorted(ip for ip in feats if ip.startswith("198.51.100.") and 10 <= int(ip.split(".")[-1]) <= 39)
        ident = "flash_crowd_sources(198.51.100.10-39)"
        att_rows = [r for r in rows if r["_ip"] in fc_ips]
        json.dump({t: sorted(r["_t"] for r in att_rows if r["_ip"] == t) for t in fc_ips}, open(ts_file, "w"))
        agg = ip_features([dict(r, _ip="ALL") for r in att_rows]).get("ALL", {})
        att_feat = {"n_sources": len(fc_ips), "agg_n": agg.get("n"), "agg_span_s": agg.get("span_s"), "avg_bytes": agg.get("avg_bytes"),
                    "n_404": agg.get("n_404"), "n_401": agg.get("n_401"), "n_403": agg.get("n_403"),
                    "per_source_cv": {k: feats[k]["cv"] for k in fc_ips[:5]},
                    "max_per_source_n": max((feats[k]["n"] for k in fc_ips), default=0)}
        att_403 = sum(feats[k]["n_403"] for k in fc_ips)
    else:
        att_rows = [r for r in rows if r["_ip"] == att_ip]
        json.dump({att_ip: sorted(r["_t"] for r in att_rows)}, open(ts_file, "w"))
        att_feat = feats.get(att_ip, {})
        att_403 = att_feat.get("n_403", 0)
        ident = att_ip

    cycs = [cyc_min(seen[k]) for k in sorted(seen)]
    threat_cycles = [c for c in cycs if c["threat_detected"]]
    classes = sorted({c["threat_type"] for c in cycs})
    blocklist_entries = blocklist_ips()

    # Doğru tespit: doğru sınıf + doğru hedef + onaylı uygun eylem uygulandı (observe = kaçırıldı)
    correct = [c for c in threat_cycles if c["threat_type"] == expected and c["target_ip"] == att_ip and c["verdict"] == "APPROVED"
               and c["approved_action"] in ACTIONS_OK and c["executed_actions"]
               and any(a["target"] == att_ip and a["type"] in ACTIONS_OK and a["approved"] for a in c["executed_actions"])]
    # yanlış alarm: saldırgan olmayan hedefe yönelik uygulanan herhangi bir engel/izolasyon
    wrong_actions = []
    for c in cycs:
        for a in (c["executed_actions"] or []):
            if a["type"] in ("block_at_gateway", "isolate", "rate_limit") and a["approved"] and (att_ip is None or a["target"] != att_ip):
                wrong_actions.append({"cycle_id": c["cycle_id"], "type": c["threat_type"], "action": a})
    wrong_blocklist = [ip for ip in set(list(block_first_seen.keys()) + blocklist_entries) if att_ip is None or ip != att_ip]
    first_correct = min(correct, key=lambda c: c["ts"]) if correct else None

    if name == "flash_crowd":
        verdict_ok = (not threat_cycles) and not wrong_blocklist and not wrong_actions
        detected = None
        fc_label_seen = "FLASH_CROWD" in classes
    else:
        verdict_ok = bool(correct)
        detected = bool(correct)
        fc_label_seen = None
    # sınıf: ilk tehdit döngüsünün sınıfı (yoksa gözlenen sınıflar)
    first_threat = min(threat_cycles, key=lambda c: c["ts"]) if threat_cycles else None
    rec = {
        "order_pos": order_pos, "scenario": name, "run": idx, "expected_class": expected, "attacker_identity": ident,
        "t0": t0, "attack_wall_s": attack_wall, "observation_end_s": round(t_end_obs - t0, 1),
        "detected_correct_class_and_action": detected, "scenario_pass": verdict_ok,
        "first_threat_class": first_threat["threat_type"] if first_threat else None,
        "classes_seen_in_cycles": classes,
        "first_correct_decision_cycle": first_correct["cycle_id"] if first_correct else None,
        "time_to_enforce_s": round(first_correct["enforced_at"] - t0, 2) if first_correct and first_correct.get("enforced_at") else None,
        "block_rule_first_seen_in_blocklist_s": ({k: round(v, 2) for k, v in block_first_seen.items()}),
        "attacker_403_responses_in_gateway_log": att_403,
        "blocklist_after_run": blocklist_entries,
        "wrong_target_actions": wrong_actions, "wrong_blocklist_entries": wrong_blocklist,
        "flash_crowd_label_seen": fc_label_seen,
        "attacker_ground_truth_from_nginx_log": att_feat,
        "n_cycles": len(cycs), "cycles": cycs,
        "attack_stdout_tail": out_txt[-400:],
    }
    log(f"[{order_pos}] {name}#{idx} bitti: pass={verdict_ok} first_class={rec['first_threat_class']} classes={classes} "
        f"t_enforce={rec['time_to_enforce_s']} 403s={att_403} wrong={len(wrong_actions)}/{len(wrong_blocklist)} wall={attack_wall}s")
    return rec


def main():
    seed = int(time.time())
    rnd = random.Random(seed)
    plan = [(n, i) for n in CMDS for i in (1, 2, 3)]
    rnd.shuffle(plan)
    log(f"rastgele sira seed={seed}: {plan}")
    results = {"seed": seed, "order": plan, "started": datetime.now().isoformat(), "runs": []}
    last_end = None
    for pos, (name, idx) in enumerate(plan, 1):
        if last_end is not None:
            wait = MIN_GAP_S - (time.time() - last_end)
            if wait > 0:
                log(f"kosular arasi bekleme {wait:.0f}s")
                time.sleep(wait)
        rec = run_one(name, idx, pos)
        results["runs"].append(rec)
        last_end = time.time()
        json.dump(results, open(OUT, "w", encoding="utf-8"), indent=1, ensure_ascii=False)
    results["finished"] = datetime.now().isoformat()
    json.dump(results, open(OUT, "w", encoding="utf-8"), indent=1, ensure_ascii=False)
    log("TUM KOSULAR BITTI")


if __name__ == "__main__":
    main()
