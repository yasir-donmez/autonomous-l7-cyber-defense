import os
import json
import time
from datetime import datetime
from typing import List, Dict, Optional
from agents.config import LOG_FILE_PATH, WINDOW_SIZE_SECONDS, ALLOWLIST
from agents.models import WindowStats, IPStats
from agents.state import system_state

class ObserverAgent:
    def __init__(self, log_path: str = LOG_FILE_PATH):
        self.log_path = log_path
        self.last_pos = 0
        if os.path.exists(self.log_path):
            try:
                with open(self.log_path, "r", encoding="utf-8") as f:
                    f.seek(0, os.SEEK_END)
                    self.last_pos = f.tell()
            except Exception:
                self.last_pos = 0
        self.last_step_time = time.time()

    def read_new_lines(self) -> List[dict]:
        if not os.path.exists(self.log_path):
            return []

        entries = []
        try:
            with open(self.log_path, "r", encoding="utf-8") as f:
                f.seek(self.last_pos)
                lines = f.readlines()
                self.last_pos = f.tell()

                for line in lines:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        record = json.loads(line)
                        entries.append(record)
                    except json.JSONDecodeError:
                        pass
        except Exception as e:
            system_state.log_thought("OBSERVER", f"Log okuma hatası: {str(e)}", level="WARN")

        return entries

    def process_window(self, entries: List[dict], elapsed_seconds: Optional[float] = None) -> WindowStats:
        now = time.time()
        window_start_str = datetime.now().strftime("%Y-%m-%dT%H:%M:%S")

        duration = elapsed_seconds if (elapsed_seconds is not None and elapsed_seconds > 0) else float(WINDOW_SIZE_SECONDS)
        total_reqs = len(entries)
        req_per_sec = total_reqs / duration

        ip_counts: Dict[str, dict] = {}
        endpoints: Dict[str, int] = {}
        total_errors = 0
        total_auth_fails = 0
        total_bytes = 0

        for r in entries:
            xff = r.get("x_forwarded_for") or r.get("http_x_forwarded_for")
            if xff and xff != "-" and str(xff).strip():
                ip = str(xff).split(",")[0].strip()
            else:
                ip = r.get("remote_addr", "unknown")
            status_code = int(r.get("status", 200))
            uri = r.get("request_uri", "/")
            # strip query params for grouping
            base_endpoint = uri.split("?")[0]
            endpoints[base_endpoint] = endpoints.get(base_endpoint, 0) + 1

            bytes_sent = int(r.get("bytes_sent") or r.get("body_bytes_sent", 0))
            total_bytes += bytes_sent

            # Parse timestamp for inter-request interval analysis (prefer high-resolution $msec)
            t_val = None
            if "msec" in r and r["msec"]:
                try:
                    t_val = float(r["msec"])
                except Exception:
                    t_val = None

            if t_val is None:
                t_val = r.get("timestamp")
                if t_val is None:
                    iso_str = r.get("time_local")
                    if iso_str:
                        try:
                            t_val = datetime.fromisoformat(iso_str.replace("Z", "+00:00")).timestamp()
                        except Exception:
                            t_val = now
                    else:
                        t_val = now

            if ip not in ip_counts:
                ip_counts[ip] = {
                    "count": 0,
                    "auth_fails": 0,
                    "errors": 0,
                    "endpoints": set(),
                    "total_bytes": 0,
                    "timestamps": [],
                    "user_agents": set()
                }

            ip_counts[ip]["count"] += 1
            ip_counts[ip]["endpoints"].add(base_endpoint)
            ip_counts[ip]["total_bytes"] += bytes_sent
            ip_counts[ip]["timestamps"].append(t_val)
            if r.get("http_user_agent"):
                ip_counts[ip]["user_agents"].add(str(r["http_user_agent"]))

            if status_code in [401, 403]:
                total_auth_fails += 1
                ip_counts[ip]["auth_fails"] += 1

            if status_code >= 400:
                total_errors += 1
                ip_counts[ip]["errors"] += 1

        unique_ips = len(ip_counts)
        max_req_per_ip = max([data["count"] for data in ip_counts.values()], default=0)
        error_rate = (total_errors / total_reqs) if total_reqs > 0 else 0.0
        auth_fail_rate = (total_auth_fails / total_reqs) if total_reqs > 0 else 0.0
        avg_payload = (total_bytes / total_reqs) if total_reqs > 0 else 0.0

        # Construct top IPs list with behavioral malware indicators (beaconing & exfiltration)
        top_ips_list: List[IPStats] = []
        sorted_ips = sorted(ip_counts.items(), key=lambda x: x[1]["count"], reverse=True)
        for ip, d in sorted_ips[:10]:
            ts_list = sorted(d["timestamps"])
            is_periodic = False
            beaconing_score = 0.0
            raw_cv = 1.0

            # Korumalı altyapı ve allowlist IP'leri için beaconing analizi yapılmaz
            is_protected = (ip in ALLOWLIST or ip in ["locust", "locust-traffic", "gateway", "nginx-gateway"])
            if not is_protected and len(ts_list) >= 4:
                intervals = [ts_list[i] - ts_list[i - 1] for i in range(1, len(ts_list))]
                valid_intervals = [dt for dt in intervals if dt > 0.001]
                if len(valid_intervals) >= 3:
                    mean_int = sum(valid_intervals) / len(valid_intervals)
                    if 0.05 <= mean_int <= 10.0:
                        var_int = sum((x - mean_int) ** 2 for x in valid_intervals) / len(valid_intervals)
                        std_dev = var_int ** 0.5
                        cv = std_dev / mean_int if mean_int > 0 else 1.0
                        raw_cv = round(cv, 4)
                        if cv < 0.12:  # Gerçek C2 beaconing (Cobalt Strike, Sliver vb. çok düşük jitter ~0.015)
                            is_periodic = True
                            beaconing_score = round(max(0.0, min(1.0, 1.0 - cv)), 2)

            total_b = d["total_bytes"]
            avg_b = round(total_b / d["count"], 1) if d["count"] > 0 else 0.0

            top_ips_list.append(IPStats(
                ip=ip,
                req_count=d["count"],
                auth_fail_count=d["auth_fails"],
                unique_endpoints_count=len(d["endpoints"]),
                error_count=d["errors"],
                total_bytes=total_b,
                avg_bytes=avg_b,
                beaconing_score=beaconing_score,
                is_periodic=is_periodic,
                raw_cv=raw_cv
            ))

        stats = WindowStats(
            timestamp=now,
            window_start=window_start_str,
            window_duration_seconds=int(round(duration)),
            total_requests=total_reqs,
            req_per_sec=req_per_sec,
            unique_ips=unique_ips,
            max_req_per_ip=max_req_per_ip,
            error_rate=error_rate,
            auth_fail_rate=auth_fail_rate,
            unique_endpoints=len(endpoints),
            avg_payload_size=avg_payload,
            top_ips=top_ips_list,
            endpoints=endpoints
        )

        system_state.add_window(stats)
        if entries:
            system_state.add_raw_requests(entries)

        # Log thought if traffic exists
        if total_reqs > 0:
            system_state.log_thought(
                "OBSERVER",
                f"Pencere özeti: {total_reqs} istek ({req_per_sec:.1f} req/s), {unique_ips} tekil IP, hata oranı: %{error_rate*100:.1f}, yetki hatası: %{auth_fail_rate*100:.1f}"
            )

        return stats

    def step(self) -> WindowStats:
        now = time.time()
        elapsed = now - self.last_step_time
        self.last_step_time = now
        new_entries = self.read_new_lines()
        return self.process_window(new_entries, elapsed_seconds=elapsed)
