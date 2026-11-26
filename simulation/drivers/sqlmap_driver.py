"""
simulation/drivers/sqlmap_driver.py
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
sqlmap Otomatik SQLi Zafiyet Keşif / Probe Sürücüsü:
  - sqlmap CLI kullanarak hedef uç nokta parametreleri üzerinde SQLi taraması yapar.
  - Sabit sayı uydurmaz; süreç çıkış kodunu ve çıktıdan gerçek test/istek sayılarını okur.
"""
import re
import shutil
import asyncio
import subprocess
import tempfile
from typing import Dict, Any

from simulation.drivers.base_driver import BaseDriver
from simulation.schema import ScenarioConfig


class SqlmapDriver(BaseDriver):
    async def _run_single(self, sqlmap_bin: str, full_url: str, ip: str, duration: int, out_dir: str) -> Dict[str, Any]:
        cmd = [
            sqlmap_bin,
            "-u", f"{full_url}?id=1&category=electronics",
            "--batch",
            "--flush-session",
            "--output-dir", out_dir,
            "--headers", f"X-Forwarded-For: {ip}",
            "--threads", "1",
            "--delay", "0.10",
            "--level", "1",
            "--risk", "1",
        ]
        proc = None
        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            stdout_b, stderr_b = await asyncio.wait_for(proc.communicate(), timeout=duration + 18)
            out_txt = stdout_b.decode("utf-8", errors="ignore")
            err_txt = stderr_b.decode("utf-8", errors="ignore")
            testing_lines = len(re.findall(r"\[INFO\]\s+testing\s+", out_txt))
            return {
                "ip": ip,
                "return_code": proc.returncode,
                "tests_run": testing_lines,
                "stderr": err_txt.strip()[:200] if proc.returncode != 0 else "",
            }
        except asyncio.TimeoutError:
            if proc is not None and proc.returncode is None:
                proc.kill()
                await proc.wait()
            return {"ip": ip, "return_code": -1, "tests_run": 0, "error": "timeout"}
        except Exception as e:
            return {"ip": ip, "return_code": -1, "tests_run": 0, "error": str(e)}

    async def execute(self, scenario: ScenarioConfig, target_url: str) -> Dict[str, Any]:
        sqlmap_bin = shutil.which("sqlmap")
        endpoint = scenario.target.endpoint
        full_url = f"{target_url.rstrip('/')}{endpoint}"
        hosts = list(scenario.client.ip_pool) or ["192.0.2.30"]

        stats: Dict[str, Any] = {
            "total_sent": 0,
            "status_codes": {},
            "errors": 0,
            "tool": "sqlmap",
            "host_runs": [],
        }

        if not sqlmap_bin:
            stats["fallback_to_python"] = True
            from simulation.drivers.python_driver import PythonDriver
            return await PythonDriver().execute(scenario, target_url)

        with tempfile.TemporaryDirectory() as tmp_dir:
            tasks = [
                self._run_single(sqlmap_bin, full_url, ip, scenario.duration_seconds, tmp_dir)
                for ip in hosts
            ]
            results = await asyncio.gather(*tasks)

        for res in results:
            stats["host_runs"].append(res)
            stats["total_sent"] += int(res.get("tests_run", 0))
            if res.get("return_code", 0) != 0 or "error" in res:
                stats["errors"] += 1

        return stats
