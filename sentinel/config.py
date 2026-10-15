from __future__ import annotations
import json
import os
from dataclasses import asdict, dataclass
from pathlib import Path


def data_dir() -> Path:
    return Path(os.getenv("LOCALAPPDATA", str(Path.home()))) / "Sentinel"


@dataclass
class Config:
    poll_seconds: int = 3
    window_seconds: int = 1800
    min_beacon_observations: int = 6
    max_interval_cv: float = 0.15
    min_interval_seconds: int = 10
    fanout_threshold: int = 25
    retention_days: int = 14
    max_rows: int = 100000
    sysmon_enabled: bool = False
    external_enabled: bool = False
    vt_enabled: bool = False
    abuse_enabled: bool = False
    ai_enabled: bool = False
    ai_endpoint: str = ""
    ai_model: str = ""
    minimize_to_tray: bool = True
    close_to_tray: bool = False
    native_notifications: bool = True

    def validate(self):
        bounds = {"poll_seconds": (1, 300), "window_seconds": (60, 86400),
                  "min_beacon_observations": (4, 1000), "max_interval_cv": (0.01, 1),
                  "min_interval_seconds": (1, 3600), "fanout_threshold": (5, 10000),
                  "retention_days": (1, 365), "max_rows": (1000, 1000000)}
        for key, (low, high) in bounds.items():
            v = getattr(self, key)
            if isinstance(v, bool) or not isinstance(v, (int, float)) or not low <= v <= high:
                raise ValueError(f"Invalid {key}: expected {low}..{high}")
            if key != "max_interval_cv" and not isinstance(v, int):
                raise ValueError(f"{key} must be an integer")
        for key in ("sysmon_enabled", "external_enabled", "vt_enabled", "abuse_enabled", "ai_enabled",
                    "minimize_to_tray", "close_to_tray", "native_notifications"):
            if not isinstance(getattr(self, key), bool):
                raise ValueError(f"{key} must be true/false")
        for key in ("ai_endpoint", "ai_model"):
            if not isinstance(getattr(self, key), str):
                raise ValueError(f"{key} must be a string")
        return self

    @classmethod
    def load(cls, path: Path):
        if not path.exists():
            return cls()
        return cls(**json.loads(path.read_text(encoding="utf-8"))).validate()

    def save(self, path: Path):
        self.validate()
        path.parent.mkdir(parents=True, exist_ok=True)
        temp = path.with_suffix(".tmp")
        temp.write_text(json.dumps(asdict(self), indent=2), encoding="utf-8")
        temp.replace(path)

