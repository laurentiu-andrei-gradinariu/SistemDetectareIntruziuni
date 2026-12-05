import time
from dataclasses import dataclass, field
from config import RuleConfig
from typing import Dict, Any, List


@dataclass
class IPWindowTracker:
    window_start : float = field(default_factory=time.time)
    syn_count : int = 0
    ack_count : int = 0
    rst_count : int = 0
    scanned_ports : set = field(default_factory=set)

    def reset_if_expired(self, now: float, window_sec: float) -> None:
        if now - self.window_start > window_sec:
            self.syn_count = 0
            self.ack_count = 0
            self.rst_count = 0
            self.scanned_ports.clear()
            self.window_start = now

class RuleEngine:
    def __init__(self, config: RuleConfig):
        self.config = config
        self.trackers: Dict[str, IPWindowTracker] = {}

    def update_config(self, new_config: RuleConfig) -> None:
        self.config = new_config

    def process_event(self, event: Dict[str, Any]) -> List[Dict[str, Any]]:
        alerts = []
        now = time.time()

        ip_src = event.get("ip_src", "")
        ip_dst = event.get("ip_dst", "")
        port_dst = event.get("port_dst", 0)
        old_st = event.get("old_state", "")
        new_st = event.get("new_state", "")
        event_str = event.get("event", "")

        if ip_src == ip_dst and ip_src != "127.0.0.1":
            alerts.append({"type" : "LAND_ATTACK", "ip_src" : ip_src})

        if ip_src not in self.trackers:
            self.trackers[ip_src] = IPWindowTracker()

        tracker = self.trackers[ip_src]
        tracker.reset_if_expired(now, self.config.time_window)

        if old_st == "CLOSED" and new_st == "SYN_SENT":
            tracker.syn_count += 1
            tracker.scanned_ports.add(port_dst)

            if tracker.syn_count >= self.config.syn_flood_threshold:
                alerts.append({
                    "type" : "SYN_FLOOD",
                    "ip_src" : ip_src,
                    "count" : tracker.syn_count,
                    "threshold" : self.config.syn_flood_threshold,
                    "window_sec" : self.config.time_window
                })
                tracker.syn_count = 0

            if len(tracker.scanned_ports) > self.config.port_scan_threshold:
                alerts.append({
                    "type" : "PORT_SCAN",
                    "ip_src" : ip_src,
                    "unique_ports" : len(tracker.scanned_ports),
                    "threshold" : self.config.port_scan_threshold,
                    "window_sec" : self.config.time_window
                })
                tracker.scanned_ports.clear()

        if old_st == "CLOSED" and "ACK" in event_str and "SYN" not in event_str:
            tracker.ack_count += 1
            if tracker.ack_count >= self.config.ack_flood_threshold:
                alerts.append({
                    "type" : "ACK_FLOOD",
                    "ip_src" : ip_src,
                    "count" : tracker.ack_count,
                    "threshold" : self.config.ack_flood_threshold,
                    "window_sec" : self.config.time_window
                })
                tracker.ack_count = 0

        if "RST" in event_str:
            tracker.rst_count += 1
            if tracker.rst_count >= self.config.rst_storm_threshold:
                alerts.append({
                    "type" : "RST_STORM",
                    "ip_src" : ip_src,
                    "count" : tracker.rst_count,
                    "threshold" : self.config.rst_storm_threshold,
                    "window_sec" : self.config.time_window
                })
                tracker.rst_count = 0

        return alerts