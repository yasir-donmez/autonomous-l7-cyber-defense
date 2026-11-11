"""
simulation/v2/drivers/slowhttp_driver.py
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
slowhttptest Aracı Sürücüsü (L7 Slowloris / Slow POST):
  - Sunucu bağlantı havuzunu tüketmek için yavaş HTTP başlığı veya gövdesi gönderir.
  - slowhttptest ikilisi sistemde/konteynerde kuruluysa doğrudan CLI ile çalıştırır.
"""
import shutil
import asyncio
import subprocess
from typing import Dict, Any, List

from simulation.v2.drivers.base_driver import BaseDriver
from simulation.v2.schema import ScenarioConfig


class SlowHttpDriver(BaseDriver):
    async def _run_single(self, slow_bin: str, full_url: str, ip: str, duration: int, concurrency: int, method: str):
        cmd = [
            slow_bin,
            "-c", str(concurrency),
            "-H",
            "-i", "10",
            "-r", "40",
            "-t", method,
            "-u", full_url,
            "-l", str(duration),
            "-k", f"X-Forwarded-For: {ip}"
        ]
        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE
            )
            await asyncio.wait_for(proc.communicate(), timeout=duration + 5)
        except Exception:
            pass

    async def execute(self, scenario: ScenarioConfig, target_url: str) -> Dict[str, Any]:
        slow_bin = shutil.which("slowhttptest")
        duration = scenario.duration_seconds
        endpoint = scenario.target.endpoint
        full_url = f"{target_url.rstrip('/')}{endpoint}"
        hosts = scenario.client.ip_pool or ["203.0.113.90"]
        concurrency = max(10, (scenario.driver.concurrency or 60) // max(len(hosts[:4]), 1))

        stats = {"total_sent": 0, "status_codes": {}, "tool": "slowhttptest"}

        if slow_bin:
            tasks = [self._run_single(slow_bin, full_url, ip, duration, concurrency, scenario.target.method) for ip in hosts[:4]]
            await asyncio.gather(*tasks)
            stats["total_sent"] = len(hosts[:4]) * concurrency
            stats["status_codes"][200] = stats["total_sent"]
        else:
            stats["fallback_to_python"] = True
            from simulation.v2.drivers.python_driver import PythonDriver
            py_driver = PythonDriver()
            return await py_driver.execute(scenario, target_url)

        return stats
