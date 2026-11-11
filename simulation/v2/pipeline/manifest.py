"""
simulation/v2/pipeline/manifest.py
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
Senaryo Koşu Manifestosu (Ground-Truth Manifest):
  - Her simülasyon koşusunun zaman damgası aralığını, atanan saldırgan IP'lerini ve
    meşru IP'lerini loglardan bağımsız olarak JSON manifestosuna kaydeder.
  - doc/TRAFIK_TASARIMI.md Bölüm 5 uyarınca hatasız zemin gerçeği (ground truth) sağlar.
"""
import json
import time
from pathlib import Path
from typing import List, Dict, Any, Optional
from pydantic import BaseModel, Field


class ScenarioManifestRecord(BaseModel):
    run_id: str
    scenario_name: str
    category: str
    start_time: float
    end_time: float
    duration_seconds: float
    attacker_ips: List[str] = Field(default_factory=list)
    benign_ips: List[str] = Field(default_factory=list)
    stats: Dict[str, Any] = Field(default_factory=dict)
    tool: str = "custom"
    seed: int = 42


class ManifestManager:
    def __init__(self, manifest_file: Optional[Path | str] = None):
        if manifest_file is None:
            from simulation.v2.config import MANIFEST_DIR
            self.manifest_file = MANIFEST_DIR / "scenario_manifest.json"
        else:
            self.manifest_file = Path(manifest_file)
        self.records: List[ScenarioManifestRecord] = []
        self._load()

    def _load(self):
        if self.manifest_file.exists():
            try:
                with open(self.manifest_file, "r", encoding="utf-8") as f:
                    data = json.load(f)
                    self.records = [ScenarioManifestRecord(**r) for r in data]
            except Exception:
                self.records = []

    def save(self):
        self.manifest_file.parent.mkdir(parents=True, exist_ok=True)
        with open(self.manifest_file, "w", encoding="utf-8") as f:
            json.dump([r.model_dump() for r in self.records], f, indent=2, ensure_ascii=False)

    def add_record(self, record: ScenarioManifestRecord):
        self.records.append(record)
        self.save()

    def clear(self):
        self.records.clear()
        if self.manifest_file.exists():
            self.manifest_file.unlink()
