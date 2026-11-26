"""
simulation/drivers/ffuf_driver.py
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
ffuf (Fuzz Faster U Fool) Dizin ve Hassas Dosya Tarama Sürücüsü:
  - ffuf CLI kullanarak gizli yapılandırma, yedek ve yönetim yollarını tarar.
  - Tüm saldırgan IP'lerini eşzamanlı ve kontrollü hızla (-rate) çalıştırarak
    çoklu zaman penceresi (3s) boyunca gerçekçi tarama izi üretir.
"""
import json
import shutil
import asyncio
import subprocess
import tempfile
from pathlib import Path
from typing import Dict, Any

from simulation.drivers.base_driver import BaseDriver
from simulation.schema import ScenarioConfig

DEFAULT_WORDLIST = [
    ".env", ".env.local", ".env.prod", ".env.backup", ".git/config", ".git/HEAD",
    ".gitignore", ".svn/entries", ".htaccess", ".htpasswd", "robots.txt", "sitemap.xml",
    "admin", "admin/login", "admin/config", "admin/backup.sql", "administrator",
    "backup.sql", "backup.tar.gz", "backup.zip", "database.sql", "db.sql", "dump.sql",
    "wp-config.php", "wp-config.php.bak", "wp-login.php", "xmlrpc.php", "phpinfo.php",
    "phpmyadmin/index.php", "pma/", "server-status", "server-info", "actuator",
    "actuator/env", "actuator/health", "actuator/heapdump", "actuator/mappings",
    "swagger.json", "swagger-ui.html", "openapi.json", "v2/api-docs", "v3/api-docs",
    "api/v1/users", "api/v1/admin", "api/config", "internal/admin", "internal/metrics",
    "debug/vars", "debug/pprof", "metrics", "graphql", "console", "panel",
    "config.json", "config.yml", "settings.py", "secrets.json", "credentials.json",
    "logs/error.log", "logs/access.log", "orders/../../../../etc/passwd",
    "orders/..%2f..%2f..%2fetc%2fshadow",
]


class FfufDriver(BaseDriver):
    async def _run_ip(
        self,
        ffuf_bin: str,
        full_url: str,
        ip: str,
        tmp_words: str,
        threads: str,
        rate_per_ip: int,
        duration: int,
    ) -> Dict[str, Any]:
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as fo:
            tmp_out = fo.name
        res: Dict[str, Any] = {"total": 0, "codes": {}, "error": None}
        try:
            cmd = [
                ffuf_bin,
                "-u", full_url,
                "-w", tmp_words,
                "-t", threads,
                "-rate", str(rate_per_ip),
                "-maxtime", str(duration),
                "-mc", "all",
                "-o", tmp_out,
                "-of", "json",
                "-H", f"X-Forwarded-For: {ip}",
                "-H", "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) ffuf/2.1.0",
                "-s",
            ]
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            _, stderr_b = await asyncio.wait_for(
                proc.communicate(),
                timeout=duration + 10,
            )
            if proc.returncode != 0:
                res["error"] = stderr_b.decode("utf-8", errors="ignore").strip()[:300]

            out_p = Path(tmp_out)
            if out_p.exists() and out_p.stat().st_size > 0:
                data = json.loads(out_p.read_text(encoding="utf-8"))
                for res_item in data.get("results", []):
                    sc = int(res_item.get("status", 0))
                    res["total"] += 1
                    res["codes"][sc] = res["codes"].get(sc, 0) + 1
        except Exception as e:
            res["error"] = str(e)
        finally:
            Path(tmp_out).unlink(missing_ok=True)
        return res

    async def execute(self, scenario: ScenarioConfig, target_url: str) -> Dict[str, Any]:
        ffuf_bin = shutil.which("ffuf")
        full_url = f"{target_url.rstrip('/')}/FUZZ"
        ip_pool = list(scenario.client.ip_pool) or ["192.0.2.10"]
        threads = str(max(1, min(8, scenario.driver.concurrency or 4)))
        rate_per_ip = int(scenario.driver.tool_args.get("rate_per_ip", 10))

        stats: Dict[str, Any] = {"total_sent": 0, "status_codes": {}, "errors": 0, "tool": "ffuf"}

        if not ffuf_bin:
            stats["fallback_to_python"] = True
            from simulation.drivers.python_driver import PythonDriver
            return await PythonDriver().execute(scenario, target_url)

        expanded_words = []
        for round_idx in range(3):
            for w in DEFAULT_WORDLIST:
                expanded_words.append(w if round_idx == 0 else f"{w}?v={round_idx}")

        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False, encoding="utf-8") as f:
            f.write("\n".join(expanded_words) + "\n")
            tmp_words = f.name

        try:
            results = await asyncio.gather(
                *[
                    self._run_ip(ffuf_bin, full_url, ip, tmp_words, threads, rate_per_ip, scenario.duration_seconds)
                    for ip in ip_pool
                ]
            )
            for item in results:
                stats["total_sent"] += item["total"]
                for sc, cnt in item["codes"].items():
                    stats["status_codes"][sc] = stats["status_codes"].get(sc, 0) + cnt
                if item["error"]:
                    stats["errors"] += 1
                    stats["stderr"] = item["error"]
        finally:
            Path(tmp_words).unlink(missing_ok=True)

        return stats
