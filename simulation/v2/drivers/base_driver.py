"""
simulation/v2/drivers/base_driver.py
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
Simülasyon Sürücüleri İçin Temel Soyut Sınıf (Base Driver):
  - Tüm araç ve betik sürücüleri bu sınıftan türer.
  - execute() metodu çalıştırılan senaryonun özet metriklerini (istek sayısı, durum kodları vb.) döner.
"""
from abc import ABC, abstractmethod
from typing import Dict, Any
from simulation.v2.schema import ScenarioConfig


class BaseDriver(ABC):
    @abstractmethod
    async def execute(self, scenario: ScenarioConfig, target_url: str) -> Dict[str, Any]:
        """
        Senaryoyu yürütür ve çalışma istatistiklerini döner.
        """
        pass
