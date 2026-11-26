"""
simulation/drivers/slowhttp_driver.py
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
slowhttptest Aracı Sürücüsü (L7 Slowloris Soket Tüketimi):
  - Gerçek slowhttptest ikilisini geçerli CLI bayraklarıyla (-H -g -o) çalıştırır.
  - Hatalı '-k X-Forwarded-For' kullanımını içermez; gerçek kaynak konteyner IP'sini
    raporlayarak manifestoya doğru işlenmesini sağlar ve CSV özetini okur.
"""
import csv
import shutil
import socket
import asyncio
import subprocess
import tempfile
from pathlib import Path
from typing import Dict, Any

from simulation.drivers.base_driver import BaseDriver
from simulation.schema import ScenarioConfig


def _detect_container_ip() -> str:
    try:
        return socket.gethostbyname(socket.gethostname())
    except Exception:
        return "127.0.0.1"


class SlowHttpDriver(BaseDriver):
    async def execute(self, scenario: ScenarioConfig, target_url: str) -> Dict[str, Any]:
        slow_bin = shutil.which("slowhttptest")
        duration = scenario.duration_seconds
        endpoint = scenario.target.endpoint
        full_url = f"{target_url.rstrip('/')}{endpoint}"
        concurrency = max(10, int(scenario.driver.concurrency or 80))

        stats: Dict[str, Any] = {
            "total_sent": 0,
            "status_codes": {},
            "errors": 0,
            "tool": "slowhttptest",
        }

        if not slow_bin:
            stats["fallback_to_python"] = True
            from simulation.drivers.python_driver import PythonDriver
            return await PythonDriver().execute(scenario, target_url)

        stats["source_ip"] = _detect_container_ip()
        with tempfile.TemporaryDirectory() as tmp_dir:
            out_prefix = str(Path(tmp_dir) / "slowloris_report")
            cmd = [
                slow_bin,
                "-c", str(concurrency),
                "-H",
                "-i", "10",
                "-r", "6",
                "-t", scenario.target.method,
                "-u", full_url,
                "-l", str(duration),
                "-g",
                "-o", out_prefix,
            ]
            proc = None
            try:
                proc = await asyncio.create_subprocess_exec(
                    *cmd,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                )
                _, stderr_b = await asyncio.wait_for(proc.communicate(), timeout=duration + 10)
                stats["return_code"] = proc.returncode
                if proc.returncode != 0:
                    stats["stderr"] = stderr_b.decode("utf-8", errors="ignore").strip()[:300]

                csv_path = Path(f"{out_prefix}.csv")
                if csv_path.exists() and csv_path.stat().st_size > 0:
                    peak_connected = 0
                    max_closed = 0
                    with open(csv_path, "r", encoding="utf-8", errors="ignore") as f:
                        reader = csv.DictReader(f)
                        for row in reader:
                            conn_val = int(float(row.get("Connected", 0) or 0))
                            pend_val = int(float(row.get("Pending", 0) or 0))
                            closed_val = int(float(row.get("Closed", 0) or 0))
                            peak_connected = max(peak_connected, conn_val + pend_val)
                            max_closed = max(max_closed, closed_val)
                    stats["total_sent"] = max(peak_connected, max_closed)
                    stats["peak_connections"] = peak_connected
                    stats["closed_connections"] = max_closed
                    if max_closed > 0:
                        stats["status_codes"][408] = max_closed
                else:
                    stats["note"] = "slowhttptest CSV çıktısı oluşmadı; Nginx loglarından doğrulanmalı."
            except asyncio.TimeoutError:
                if proc is not None and proc.returncode is None:
                    proc.kill()
                    await proc.wait()
                stats["error"] = "timeout"
                stats["errors"] += 1
            except Exception as e:
                stats["error"] = str(e)
                stats["errors"] += 1

        return stats
