import time
from dataclasses import dataclass, field
from config import RuleConfig
from typing import Dict, Any, List, Tuple
from collections import Counter


@dataclass
class IPWindowTracker:
    window_start : float = field(default_factory=time.time)
    syn_count : int = 0
    ack_count : int = 0
    rst_count : int = 0
    fin_count : int = 0
    scanned_ports : set = field(default_factory=set)
    target_hits : Counter = field(default_factory=Counter)

    def reset_if_expired(self, now: float, window_sec: float) -> None:
        if now - self.window_start > window_sec:
            self.syn_count = 0
            self.ack_count = 0
            self.rst_count = 0
            self.fin_count = 0
            self.scanned_ports.clear()
            self.target_hits.clear()
            self.window_start = now

@dataclass
class TargetWindowTracker:
    window_start : float = field(default_factory=time.time)
    incoming_syn: int = 0
    unique_sources: set = field(default_factory=set)

    def reset_if_expired(self, now: float, window_sec: float) -> None:
        if now - self.window_start > window_sec:
            self.incoming_syn = 0
            self.unique_sources.clear()
            self.window_start = now

class RuleEngine:
    def __init__(self, config: RuleConfig):
        self.config = config
        self.trackers: Dict[str, IPWindowTracker] = {}
        self.target_trackers: Dict[str, TargetWindowTracker] = {}
        self._last_gc: float = time.time()

    def update_config(self, new_config: RuleConfig) -> None:
        self.config = new_config

    def _cleanup_expired_trackers(self, now: float) -> None:
        if now - self._last_gc < self.config.time_window * 2:
            return
        ttl = self.config.time_window * 3
        self.trackers = {
            ip: tr for ip, tr in self.trackers.items()
            if (now - tr.window_start) <= ttl
        }
        self.target_trackers = {
            ip: tr for ip, tr in self.target_trackers.items()
            if (now - tr.window_start) <= ttl
        }
        self._last_gc = now

    def process_event(self, event: Dict[str, Any]) -> List[Dict[str, Any]]:
        alerts: List[Dict[str, Any]] = []
        now = time.time()
        self._cleanup_expired_trackers(now)

        ip_src = event.get("ip_src", "")
        ip_dst = event.get("ip_dst", "")
        port_dst = event.get("port_dst", 0)
        old_st = event.get("old_state", "")
        new_st = event.get("new_state", "")
        event_str = event.get("event", "")
        event_upper = event_str.upper()

        if ip_src == ip_dst and ip_src != "127.0.0.1":
            alerts.append({"type" : "LAND_ATTACK", "ip_src" : ip_src, "ip_dst": ip_dst, "port_dst": port_dst})

        if "XMAS" in event_upper or ("FIN" in event_upper and "PSH" in event_upper and "URG" in event_upper):
            alerts.append({
                "type" : "XMAS_SCAN",
                "ip_src" : ip_src,
                "ip_dst" : ip_dst,
                "port_dst" : port_dst,
            })
        elif "NULL" in event_upper:
            alerts.append({
                "type" : "NULL_SCAN",
                "ip_src" : ip_src,
                "ip_dst" : ip_dst,
                "port_dst" : port_dst,
            })
        elif old_st == "CLOSED" and "FIN" in event_upper and "ACK" not in event_upper:
            alerts.append({
                "type" : "FIN_SCAN",
                "ip_src" : ip_src,
                "ip_dst" : ip_dst,
                "port_dst" : port_dst,
            })

        if "INVALID" in event_upper or (old_st == "CLOSED" and ("PSH" in event_upper or "DATA" in event_upper)):
            alerts.append({
                "type" : "INVALID_TCP_STATE",
                "ip_src" : ip_src,
                "ip_dst" : ip_dst,
                "port_dst" : port_dst,
                "details" : event_str
            })

        if ip_src not in self.trackers:
            self.trackers[ip_src] = IPWindowTracker()

        tracker = self.trackers[ip_src]
        tracker.reset_if_expired(now, self.config.time_window)

        if old_st == "CLOSED" and new_st == "SYN_SENT":
            tracker.syn_count += 1
            tracker.scanned_ports.add(port_dst)
            target_key: Tuple[str, int] = (ip_dst, port_dst)
            tracker.target_hits[target_key] += 1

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

            if tracker.target_hits[target_key] >= self.config.brute_force_threshold:
                alerts.append({
                    "type" : "BRUTE_FORCE_PORT",
                    "ip_src" : ip_src,
                    "ip_dst" : ip_dst,
                    "port_dst" : port_dst,
                    "count" : tracker.target_hits[target_key],
                    "threshold" : self.config.brute_force_threshold,
                    "window_sec" : self.config.time_window
                })
                tracker.target_hits[target_key] = 0

            if ip_dst:
                if ip_dst not in self.target_trackers:
                    self.target_trackers[ip_dst] = TargetWindowTracker()
                t_tracker = self.target_trackers[ip_dst]
                t_tracker.reset_if_expired(now, self.config.time_window)
                t_tracker.incoming_syn += 1
                t_tracker.unique_sources.add(ip_src)

                if t_tracker.incoming_syn >= self.config.ddos_syn_target_threshold:
                    alerts.append({
                        "type" : "DDOS_SYN_TARGET",
                        "ip_src" : f"{len(t_tracker.unique_sources)} surse",
                        "ip_dst" : ip_dst,
                        "count" : t_tracker.incoming_syn,
                        "threshold" : self.config.ddos_syn_target_threshold,
                        "window_sec" : self.config.time_window
                    })
                    t_tracker.incoming_syn = 0
                    t_tracker.unique_sources.clear()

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

        if "FIN" in event_upper:
            tracker.fin_count += 1
            if tracker.fin_count >= self.config.fin_flood_threshold:
                alerts.append({
                    "type" : "FIN_FLOOD",
                    "ip_src" : ip_src,
                    "count" : tracker.fin_count,
                    "threshold" : self.config.fin_flood_threshold,
                    "window_sec" : self.config.time_window
                })
                tracker.fin_count = 0

        return alerts