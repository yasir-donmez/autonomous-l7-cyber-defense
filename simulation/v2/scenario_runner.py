"""
simulation/v2/scenario_runner.py
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
Senaryo Yürütücü ve Eşzamanlı Trafik Yöneticisi:
  - Belirtilen senaryo YAML dosyasını okur, ilgili sürücüyü (driver) başlatır.
  - İsteğe bağlı olarak senaryo koşarken arka planda meşru müşteri trafiğini (normal_traffic)
    eşzamanlı koşturarak gerçekçi karışık trafik üretir.
"""
import time
import asyncio
from pathlib import Path
from typing import Dict, Any, Optional

from simulation.v2.schema import ScenarioConfig
from simulation.v2.validator import validate_scenario_file
from simulation.v2.normal_traffic import NormalTrafficSimulator
from simulation.v2.drivers.base_driver import BaseDriver
from simulation.v2.drivers.python_driver import PythonDriver
from simulation.v2.drivers.k6_driver import K6Driver
from simulation.v2.drivers.ffuf_driver import FfufDriver
from simulation.v2.drivers.hydra_driver import HydraDriver
from simulation.v2.drivers.slowhttp_driver import SlowHttpDriver
from simulation.v2.drivers.sqlmap_driver import SqlmapDriver


class NormalPersonaDriver(BaseDriver):
    async def execute(self, scenario: ScenarioConfig, target_url: str) -> Dict[str, Any]:
        sim = NormalTrafficSimulator(
            target_url=target_url,
            ip_pool=scenario.client.ip_pool,
            seed=scenario.seed
        )
        mode = "flash_crowd" if scenario.category == "FLASH_CROWD" else "normal"
        concurrency = scenario.driver.concurrency or (30 if mode == "flash_crowd" else 8)
        return await sim.run(duration_seconds=scenario.duration_seconds, mode=mode, concurrency=concurrency)


DRIVER_MAP = {
    "python_custom": PythonDriver,
    "k6": K6Driver,
    "ffuf": FfufDriver,
    "hydra": HydraDriver,
    "slowhttptest": SlowHttpDriver,
    "sqlmap": SqlmapDriver,
    "normal_persona": NormalPersonaDriver
}


class ScenarioRunner:
    def __init__(self, target_url: str = "http://localhost:80"):
        self.target_url = target_url.rstrip("/")

    async def run(
        self,
        scenario: ScenarioConfig | Path | str,
        concurrent_normal_traffic: bool = False,
        normal_concurrency: int = 4
    ) -> Dict[str, Any]:
        """
        Senaryoyu yürütür. concurrent_normal_traffic=True ise arka planda meşru müşteri
        trafiğini eşzamanlı çalıştırır.
        """
        if isinstance(scenario, (str, Path)):
            ok, cfg, err = validate_scenario_file(scenario)
            if not ok or cfg is None:
                raise ValueError(f"Geçersiz senaryo: {err}")
            scenario_cfg = cfg
        else:
            scenario_cfg = scenario

        driver_cls = DRIVER_MAP.get(scenario_cfg.driver.type, PythonDriver)
        driver_instance = driver_cls()

        start_time = time.time()

        if concurrent_normal_traffic and scenario_cfg.category != "NORMAL":
            # Eşzamanlı arka plan normal müşteri trafiği
            normal_sim = NormalTrafficSimulator(target_url=self.target_url, seed=scenario_cfg.seed + 1)
            attack_task = asyncio.create_task(driver_instance.execute(scenario_cfg, self.target_url))
            normal_task = asyncio.create_task(
                normal_sim.run(
                    duration_seconds=scenario_cfg.duration_seconds,
                    mode="normal",
                    concurrency=normal_concurrency
                )
            )
            attack_stats, normal_stats = await asyncio.gather(attack_task, normal_task)
            return {
                "scenario_name": scenario_cfg.name,
                "category": scenario_cfg.category,
                "duration_seconds": scenario_cfg.duration_seconds,
                "attack_stats": attack_stats,
                "normal_background_stats": normal_stats,
                "start_time": start_time,
                "end_time": time.time()
            }
        else:
            attack_stats = await driver_instance.execute(scenario_cfg, self.target_url)
            return {
                "scenario_name": scenario_cfg.name,
                "category": scenario_cfg.category,
                "duration_seconds": scenario_cfg.duration_seconds,
                "attack_stats": attack_stats,
                "start_time": start_time,
                "end_time": time.time()
            }


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="Senaryo Koşturucu")
    parser.add_argument("--scenario", type=str, required=True, help="YAML senaryo yolu")
    parser.add_argument("--target", type=str, default="http://localhost:80", help="Hedef URL")
    parser.add_argument("--duration", type=int, default=0, help="Süre (saniye)")
    parser.add_argument("--concurrent-normal", action="store_true", help="Arka plan normal trafik")
    args = parser.parse_args()

    runner = ScenarioRunner(target_url=args.target)
    if args.duration > 0:
        import yaml
        with open(args.scenario, "r", encoding="utf-8") as f:
            y_data = yaml.safe_load(f)
        y_data["duration_seconds"] = args.duration
        sc_cfg = ScenarioConfig(**y_data)
        res = asyncio.run(runner.run(sc_cfg, concurrent_normal_traffic=args.concurrent_normal))
    else:
        res = asyncio.run(runner.run(args.scenario, concurrent_normal_traffic=args.concurrent_normal))
    print("SCENARIO RESULT:", res)
