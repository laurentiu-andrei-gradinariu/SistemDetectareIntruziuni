from dataclasses import dataclass

@dataclass
class RuleConfig:
    syn_flood_threshold : int = 50
    port_scan_threshold : int = 20
    ack_flood_threshold : int = 40
    rst_storm_threshold : int = 30
    time_window : float = 5.0