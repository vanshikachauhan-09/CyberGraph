"""CyberGraph configuration defaults and runtime settings."""

from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Dict

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "storage"
DATA_DIR.mkdir(parents=True, exist_ok=True)
DB_PATH = DATA_DIR / "cybergraph.db"
SAMPLE_DIR = BASE_DIR / "data" / "samples"
SAMPLE_DIR.mkdir(parents=True, exist_ok=True)


@dataclass
class RiskConfig:
    """Configurable weights and thresholds for combined risk scoring.

    Note: The combined risk score R = alpha*A + beta*G + gamma*T is a
    prioritization score on a 0-100 scale, NOT a calibrated probability
    of an attack.
    """

    alpha: float = 0.40  # Behavioural ML anomaly weight
    beta: float = 0.35   # Graph anomaly weight
    gamma: float = 0.25  # Temporal anomaly weight
    low_max: float = 29.9
    medium_max: float = 54.9
    high_max: float = 74.9
    alert_threshold: float = 48.0
    ml_only_threshold: float = 55.0
    temporal_window_minutes: int = 30
    coordinated_window_minutes: int = 45

    def normalized_weights(self) -> Dict[str, float]:
        total = max(self.alpha + self.beta + self.gamma, 1e-9)
        return {
            "alpha": round(self.alpha / total, 4),
            "beta": round(self.beta / total, 4),
            "gamma": round(self.gamma / total, 4),
        }

    def category(self, score: float) -> str:
        if score <= self.low_max:
            return "Low"
        if score <= self.medium_max:
            return "Medium"
        if score <= self.high_max:
            return "High"
        return "Critical"

    def to_dict(self) -> Dict:
        data = asdict(self)
        data["normalized_weights"] = self.normalized_weights()
        data["disclaimer"] = (
            "Risk scores are prioritization metrics on a 0-100 scale, "
            "not statistically calibrated probabilities of attack."
        )
        return data


@dataclass
class SyntheticConfig:
    """Parameters for synthetic enterprise dataset generation."""

    num_employees: int = 100
    num_devices: int = 150
    num_servers: int = 20
    normal_days: int = 7
    events_per_day_normal: int = 420
    eval_days: int = 3
    seed: int = 42


REQUIRED_CSV_COLUMNS = [
    "timestamp",
    "user_id",
    "device_id",
    "source_ip",
    "destination_ip",
    "server_id",
    "resource_accessed",
    "activity_type",
    "login_status",
]

OPTIONAL_CSV_COLUMNS = ["data_volume_mb", "employee_name", "department"]
LABEL_COLUMNS = ["is_anomaly", "label", "scenario", "anomaly_type", "ground_truth"]
