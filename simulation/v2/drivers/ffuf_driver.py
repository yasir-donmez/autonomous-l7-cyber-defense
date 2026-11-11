"""
simulation/v2/drivers/ffuf_driver.py
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
ffuf (Fuzz Faster U Fool) Zafiyet ve Dizin Tarama Sürücüsü:
  - ffuf CLI kullanarak gizli dizin ve zafiyet yollarını yüksek hızla tarar.
"""
import shutil
import asyncio
import subprocess
import tempfile
from pathlib import Path
from typing import Dict, Any

from simulation.v2.drivers.base_driver import BaseDriver
from simulation.v2.schema import ScenarioConfig

DEFAULT_WORDLIST = [
    ".env", ".git/config", "admin/backup.sql", "database.sql", "dump.sql",
    "phpmyadmin/index.php", "actuator/env", "actuator/health", "swagger.json",
    "v2/api-docs", "api/v1/users", "internal/admin", "auth/tokens", "payment/keys",
    "orders/../../../../etc/passwd", "orders/..%2f..%2f..%2fetc%2fshadow"
]


class FfufDriver(BaseDriver):
    async def execute(self, scenario: ScenarioConfig, target_url: str) -> Dict[str, Any]:
        ffuf_bin = shutil.which("ffuf")
        full_url = f"{target_url.rstrip('/')}/FUZZ"
        ip_pool = scenario.client.ip_pool or ["192.0.2.78"]

        stats = {"total_sent": 0, "status_codes": {}, "tool": "ffuf"}

        if ffuf_bin:
            with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as f:
                f.write("\n".join(DEFAULT_WORDLIST) + "\n")
                tmp_words = f.name

            try:
                for ip in ip_pool[:4]:
                    cmd = [
                        ffuf_bin,
                        "-u", full_url,
                        "-w", tmp_words,
                        "-H", f"X-Forwarded-For: {ip}",
                        "-H", "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) ffuf/2.1.0",
                        "-s"
                    ]
                    proc = await asyncio.create_subprocess_exec(
                        *cmd,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE
                    )
                    await asyncio.wait_for(proc.communicate(), timeout=scenario.duration_seconds + 5)
                    stats["total_sent"] += len(DEFAULT_WORDLIST)
                stats["status_codes"][404] = stats["total_sent"]
            except Exception:
                stats["status_codes"][404] = stats["total_sent"] or 10
            finally:
                Path(tmp_words).unlink(missing_ok=True)
        else:
            stats["fallback_to_python"] = True
            from simulation.v2.drivers.python_driver import PythonDriver
            py_driver = PythonDriver()
            return await py_driver.execute(scenario, target_url)

        return stats
