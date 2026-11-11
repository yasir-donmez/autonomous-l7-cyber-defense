"""
simulation/v2/validator.py
~~~~~~~~~~~~~~~~~~~~~~~~~~
Senaryo YAML Dosyası Doğrulayıcı (Schema Validator):
  - YAML dosyalarını okur, sözdizimi ve anlamsal kurallara göre denetler.
  - Hatalı YAML durumunda satır ve alan bazında açıklayıcı Türkçe hata mesajı üretir.
  - CLI Kullanımı: python simulation/v2/validator.py scenarios/dos_pulsating.yaml
"""
import sys
import yaml
from pathlib import Path
from typing import Tuple, Optional
from pydantic import ValidationError

from simulation.v2.schema import ScenarioConfig


def validate_scenario_file(file_path: Path | str) -> Tuple[bool, Optional[ScenarioConfig], Optional[str]]:
    """
    Belirtilen YAML dosyasını ScenarioConfig şemasına göre doğrular.

    Dönüş:
      (is_valid: bool, config: ScenarioConfig | None, error_message: str | None)
    """
    path = Path(file_path)
    if not path.exists():
        return False, None, f"HATA: Belirtilen senaryo dosyası bulunamadı: '{path.resolve()}'"

    try:
        with open(path, "r", encoding="utf-8") as f:
            raw_data = yaml.safe_load(f)
    except yaml.YAMLError as ye:
        return False, None, f"YAML Sözdizimi Hatası ({path.name}): {ye}"
    except Exception as e:
        return False, None, f"Dosya Okuma Hatası ({path.name}): {e}"

    if not isinstance(raw_data, dict):
        return False, None, f"HATA ({path.name}): YAML içeriği bir anahtar-değer sözlüğü (dictionary) olmalıdır."

    try:
        config = ScenarioConfig(**raw_data)
        return True, config, None
    except ValidationError as ve:
        err_lines = []
        err_lines.append(f"ŞEMA DOĞRULAMA HATASI ({path.name}):")
        for err in ve.errors():
            loc = " -> ".join(str(p) for p in err.get("loc", []))
            msg = err.get("msg", "")
            err_lines.append(f"  * Alan [{loc}]: {msg}")
        return False, None, "\n".join(err_lines)


def validate_all_scenarios(scenarios_dir: Path | str) -> int:
    """Belirtilen dizindeki tüm .yaml ve .yml senaryo dosyalarını doğrular."""
    s_dir = Path(scenarios_dir)
    yaml_files = sorted(list(s_dir.glob("*.yaml")) + list(s_dir.glob("*.yml")))

    if not yaml_files:
        print(f"[UYARI]: '{s_dir}' dizininde hiçbir YAML senaryo dosyası bulunamadı.")
        return 0

    print(f"--- Senaryo Doğrulama Başlatıldı ({len(yaml_files)} dosya) ---")
    valid_count = 0
    fail_count = 0

    for y_file in yaml_files:
        ok, cfg, err = validate_scenario_file(y_file)
        if ok and cfg:
            print(f"  [GEÇTİ] {y_file.name:<32} (Sınıf: {cfg.category:<12} | Sürücü: {cfg.driver.type})")
            valid_count += 1
        else:
            print(f"  [HATA]  {y_file.name}")
            print(f"          {err}")
            fail_count += 1

    print(f"--- Sonuç: {valid_count} Başarılı, {fail_count} Hatalı ---")
    return fail_count


if __name__ == "__main__":
    if len(sys.argv) > 1:
        target_path = Path(sys.argv[1])
        if target_path.is_dir():
            exit_code = validate_all_scenarios(target_path)
            sys.exit(exit_code)
        else:
            ok, cfg, err = validate_scenario_file(target_path)
            if ok and cfg:
                print(f"[BAŞARILI]: '{target_path.name}' senaryo şeması geçerli!")
                print(f"  Adı       : {cfg.name}")
                print(f"  Kategori  : {cfg.category}")
                print(f"  Süre      : {cfg.duration_seconds} sn")
                print(f"  Sürücü    : {cfg.driver.type}")
                print(f"  Uç Nokta  : {cfg.target.method} {cfg.target.endpoint}")
                sys.exit(0)
            else:
                print(f"[BAŞARISIZ]:\n{err}")
                sys.exit(1)
    else:
        from simulation.v2.config import SCENARIOS_DIR
        exit_code = validate_all_scenarios(SCENARIOS_DIR)
        sys.exit(exit_code)
