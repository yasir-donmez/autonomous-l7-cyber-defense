"""
simulation/drivers/hydra_driver.py
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
THC-Hydra Kaba Kuvvet (Brute-Force) Sürücüsü:
  - Hydra CLI kullanarak /auth/login formuna eşzamanlı gerçek sözlük saldırısı yapar.
  - Başarısız deneme ağırlıklı sözlük (5 kullanıcı x 18 şifre = 90 deneme/IP) ve
    dinamik deneme sayımı kullanır.
"""
import re
import shutil
import asyncio
import subprocess
import tempfile
import urllib.parse
from pathlib import Path
from typing import Dict, Any

from simulation.drivers.base_driver import BaseDriver
from simulation.schema import ScenarioConfig

HYDRA_USERS = ["admin", "user1", "yasir", "support", "manager"]
HYDRA_WRONG_PASSWORDS = [
    "123456", "password", "admin123", "qwerty123", "letmein",
    "welcome1", "pass123", "roottoor", "summer2026", "changeme",
    "admin2026", "test1234", "qwertyuiop", "secret2026", "master123",
    "default1", "access99", "login2026",
]


class HydraDriver(BaseDriver):
    async def _run_ip(
        self,
        hydra_bin: str,
        host: str,
        port: str,
        ip: str,
        tmp_users: str,
        tmp_passwords: str,
        threads: str,
        duration: int,
        expected_per_ip: int,
    ) -> Dict[str, Any]:
        form_param = f"/auth/login:username=^USER^&password=^PASS^:g=:H=X-Forwarded-For\\: {ip}:F=Invalid credentials"
        cmd = [
            hydra_bin,
            "-L", tmp_users,
            "-P", tmp_passwords,
            "-s", port,
            host,
            "http-post-form",
            form_param,
            "-t", threads,
            "-w", "2",
        ]
        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            stdout_b, stderr_b = await asyncio.wait_for(proc.communicate(), timeout=duration + 12)
            out_txt = stdout_b.decode("utf-8", errors="ignore")
            err_txt = stderr_b.decode("utf-8", errors="ignore")

            if proc.returncode != 0 and not out_txt.strip():
                return {"sent": 0, "hits": 0, "error": err_txt.strip()[:300]}

            hits = sum(1 for line in out_txt.splitlines() if "login:" in line and "password:" in line)
            m = re.search(r"(\d+)\s+valid password", out_txt)
            if m:
                hits = max(hits, int(m.group(1)))
            return {"sent": expected_per_ip, "hits": hits, "error": None}
        except Exception as e:
            return {"sent": 0, "hits": 0, "error": str(e)}

    async def execute(self, scenario: ScenarioConfig, target_url: str) -> Dict[str, Any]:
        hydra_bin = shutil.which("hydra")
        parsed = urllib.parse.urlparse(target_url)
        host = parsed.hostname or "localhost"
        port = str(parsed.port or (80 if parsed.scheme == "http" else 443))
        ip_pool = list(scenario.client.ip_pool) or ["198.51.100.70"]
        threads = str(max(1, min(4, scenario.driver.concurrency or 2)))

        stats: Dict[str, Any] = {"total_sent": 0, "status_codes": {}, "errors": 0, "tool": "hydra"}

        if not hydra_bin:
            stats["fallback_to_python"] = True
            from simulation.drivers.python_driver import PythonDriver
            return await PythonDriver().execute(scenario, target_url)

        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False, encoding="utf-8") as fu:
            fu.write("\n".join(HYDRA_USERS) + "\n")
            tmp_users = fu.name

        with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False, encoding="utf-8") as fp:
            fp.write("\n".join(HYDRA_WRONG_PASSWORDS) + "\n")
            tmp_passwords = fp.name

        expected_per_ip = len(HYDRA_USERS) * len(HYDRA_WRONG_PASSWORDS)

        try:
            results = await asyncio.gather(
                *[
                    self._run_ip(
                        hydra_bin, host, port, ip, tmp_users, tmp_passwords,
                        threads, scenario.duration_seconds, expected_per_ip,
                    )
                    for ip in ip_pool
                ]
            )
            for res in results:
                if res["error"]:
                    stats["errors"] += 1
                    stats["stderr"] = res["error"]
                    continue
                attempts = res["sent"]
                hits = res["hits"]
                stats["total_sent"] += attempts
                if hits > 0:
                    stats["status_codes"][200] = stats["status_codes"].get(200, 0) + hits
                stats["status_codes"][401] = stats["status_codes"].get(401, 0) + max(0, attempts - hits)
        finally:
            Path(tmp_users).unlink(missing_ok=True)
            Path(tmp_passwords).unlink(missing_ok=True)

        return stats
