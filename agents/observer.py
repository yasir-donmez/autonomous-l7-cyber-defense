import os
import json
import time
from datetime import datetime
from typing import List, Dict, Tuple
from agents.config import LOG_FILE_PATH, WINDOW_SIZE_SECONDS
from agents.models import WindowStats, IPStats
from agents.state import system_state

class ObserverAgent:
    def __init__(self, log_path: str = LOG_FILE_PATH):
        self.log_path = log_path
        self.last_pos = 0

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

    def process_window(self, entries: List[dict]) -> WindowStats:
        now = time.time()
        window_start_str = datetime.now().strftime("%Y-%m-%dT%H:%M:%S")

        total_reqs = len(entries)
        req_per_sec = total_reqs / max(WINDOW_SIZE_SECONDS, 1)

        ip_counts: Dict[str, dict] = {}
        endpoints: Dict[str, int] = {}
        total_errors = 0
        total_auth_fails = 0
        total_bytes = 0

        for r in entries:
            ip = r.get("remote_addr", "unknown")
            status_code = int(r.get("status", 200))
            uri = r.get("request_uri", "/")
            # strip query params for grouping
            base_endpoint = uri.split("?")[0]
            endpoints[base_endpoint] = endpoints.get(base_endpoint, 0) + 1

            bytes_sent = int(r.get("body_bytes_sent", 0))
            total_bytes += bytes_sent

            if ip not in ip_counts:
                ip_counts[ip] = {
                    "count": 0,
                    "auth_fails": 0,
                    "errors": 0,
                    "endpoints": set()
                }

            ip_counts[ip]["count"] += 1
            ip_counts[ip]["endpoints"].add(base_endpoint)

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

        # Construct top IPs list
        top_ips_list: List[IPStats] = []
        sorted_ips = sorted(ip_counts.items(), key=lambda x: x[1]["count"], reverse=True)
        for ip, d in sorted_ips[:10]:
            top_ips_list.append(IPStats(
                ip=ip,
                req_count=d["count"],
                auth_fail_count=d["auth_fails"],
                unique_endpoints_count=len(d["endpoints"]),
                error_count=d["errors"]
            ))

        stats = WindowStats(
            timestamp=now,
            window_start=window_start_str,
            window_duration_seconds=WINDOW_SIZE_SECONDS,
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
        new_entries = self.read_new_lines()
        return self.process_window(new_entries)
