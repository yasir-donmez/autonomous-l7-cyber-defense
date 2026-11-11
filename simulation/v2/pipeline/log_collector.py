"""
simulation/v2/pipeline/log_collector.py
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
Nginx Erişim Logu Toplayıcı:
  - Nginx konteyner volümünden (/var/log/nginx/access.json.log) logları doğrudan okur.
  - Dosya yoksa veya host üzerinde ise docker exec fallback'i kullanır.
  - Zaman aralığına göre (start_time <= msec <= end_time) log kayıtlarını süzer.
"""
import json
import subprocess
from pathlib import Path
from typing import List, Dict, Any, Optional

from simulation.v2.config import NGINX_LOG_PATH


class LogCollector:
    def __init__(self, container_name: str = "nginx-gateway", local_path: Optional[Path | str] = None):
        self.container_name = container_name
        if local_path:
            self.local_path = Path(local_path)
        else:
            default_p = Path(NGINX_LOG_PATH)
            self.local_path = default_p if default_p.exists() else None

    def clear_nginx_log(self) -> bool:
        """Nginx erişim logunu sıfırlar (truncate)."""
        check_paths = [self.local_path, Path("/var/log/nginx/access.json.log")]
        for p in check_paths:
            if p and p.exists():
                try:
                    with open(p, "w", encoding="utf-8") as f:
                        pass
                    return True
                except Exception:
                    pass

        try:
            cmd = ["docker", "exec", self.container_name, "sh", "-c", "truncate -s 0 /var/log/nginx/access.json.log"]
            subprocess.run(cmd, capture_output=True, text=True, check=True)
            return True
        except Exception:
            return False

    def read_all_logs(self) -> List[Dict[str, Any]]:
        """Nginx erişim logundaki tüm geçerli JSON satırlarını okur."""
        raw_text = ""
        check_paths = [self.local_path, Path("/var/log/nginx/access.json.log"), Path(NGINX_LOG_PATH)]
        for p in check_paths:
            if p and p.exists():
                try:
                    with open(p, "r", encoding="utf-8") as f:
                        raw_text = f.read()
                    if raw_text:
                        break
                except Exception:
                    pass

        if not raw_text:
            try:
                cmd = ["docker", "exec", self.container_name, "cat", "/var/log/nginx/access.json.log"]
                res = subprocess.run(cmd, capture_output=True, text=True, check=True)
                raw_text = res.stdout
            except Exception:
                return []

        entries = []
        for line in raw_text.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                record = json.loads(line)
                entries.append(record)
            except json.JSONDecodeError:
                continue

        return entries

    def get_logs_in_timerange(self, start_time: float, end_time: float) -> List[Dict[str, Any]]:
        """Belirtilen zaman aralığındaki (msec) log kayıtlarını süzer."""
        all_logs = self.read_all_logs()
        filtered = []
        for entry in all_logs:
            msec_str = entry.get("msec")
            if not msec_str:
                continue
            try:
                t = float(msec_str)
                if start_time <= t <= end_time:
                    filtered.append(entry)
            except (ValueError, TypeError):
                continue

        return filtered
