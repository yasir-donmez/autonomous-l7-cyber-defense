"""
simulation/drivers/k6_driver.py
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
k6 Yük Testi ve Dağıtık L7 HTTP Flood (DDoS) Sürücüsü:
  - Otomatik k6 JavaScript senaryosu üretir ve k6 CLI ile çalıştırır.
  - --summary-export JSON çıktısından gerçek istek ve hata sayılarını okur.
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


class K6Driver(BaseDriver):
    async def execute(self, scenario: ScenarioConfig, target_url: str) -> Dict[str, Any]:
        k6_bin = shutil.which("k6")
        duration = scenario.duration_seconds
        endpoint = scenario.target.endpoint
        full_url = f"{target_url.rstrip('/')}{endpoint}"
        rps = scenario.driver.rps or 100.0
        concurrency = scenario.driver.concurrency or 20
        ip_pool = list(scenario.client.ip_pool) or ["203.0.113.20"]

        stats: Dict[str, Any] = {"total_sent": 0, "status_codes": {}, "errors": 0, "tool": "k6"}

        if not k6_bin:
            stats["fallback_to_python"] = True
            from simulation.drivers.python_driver import PythonDriver
            return await PythonDriver().execute(scenario, target_url)

        sleep_sec = round(1.0 / max(rps / max(concurrency, 1), 1.0), 4)
        js_script = (
            "import http from 'k6/http';\n"
            "import { sleep } from 'k6';\n"
            f"export const options = {{ vus: {concurrency}, duration: '{duration}s' }};\n"
            f"const ips = {json.dumps(ip_pool)};\n"
            "export default function () {\n"
            "  const ip = ips[__VU % ips.length];\n"
            "  const headers = { 'X-Forwarded-For': ip, 'User-Agent': 'k6-load-generator/0.54.0' };\n"
            f"  http.get('{full_url}', {{ headers: headers }});\n"
            f"  sleep({sleep_sec});\n"
            "}\n"
        )

        with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False, encoding="utf-8") as f:
            f.write(js_script)
            tmp_js = f.name
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as fs:
            tmp_summary = fs.name

        try:
            proc = await asyncio.create_subprocess_exec(
                k6_bin, "run", "--quiet", "--summary-export", tmp_summary, tmp_js,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            _, stderr_b = await asyncio.wait_for(proc.communicate(), timeout=duration + 10)
            stats["return_code"] = proc.returncode
            if proc.returncode != 0:
                stats["stderr"] = stderr_b.decode("utf-8", errors="ignore").strip()[:300]

            summary_p = Path(tmp_summary)
            if summary_p.exists() and summary_p.stat().st_size > 0:
                summary = json.loads(summary_p.read_text(encoding="utf-8"))
                metrics = summary.get("metrics", {})
                http_reqs_m = metrics.get("http_reqs", {})
                http_fail_m = metrics.get("http_req_failed", {})
                total_reqs = int(http_reqs_m.get("values", {}).get("count", http_reqs_m.get("count", 0)))
                failed_reqs = int(http_fail_m.get("values", {}).get("passes", http_fail_m.get("passes", 0)))
                stats["total_sent"] = total_reqs
                stats["status_codes"][200] = max(0, total_reqs - failed_reqs)
                if failed_reqs > 0:
                    stats["errors"] = failed_reqs
                    stats["status_codes"]["failed"] = failed_reqs
        except Exception as e:
            stats["error"] = str(e)
            stats["errors"] += 1
        finally:
            Path(tmp_js).unlink(missing_ok=True)
            Path(tmp_summary).unlink(missing_ok=True)

        return stats
