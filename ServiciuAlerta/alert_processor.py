import json
import time
from typing import Dict, Any


class AlertProcessor:
    def __init__(self, log_file: str = "alerts.log"):
        self.log_file = log_file

    def process(self, alert: Dict[str, Any]) -> Dict[str, Any]:
        timestamp = time.strftime("%Y-%m-%d %H:%M:%S")

        enriched_alert = {
            "timestamp" : timestamp,
            **alert
        }

        with open(self.log_file, "a", encoding = "utf-8") as f:
            f.write(json.dumps(enriched_alert) + "\n")

        return enriched_alert


