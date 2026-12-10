import json
import time
from confluent_kafka import Producer

producer = Producer({'bootstrap.servers': 'localhost:9092'})

def trimite_eveniment(ip_src, ip_dst="192.168.1.1", port_dst=80, old_st="CLOSED", new_st="CLOSED", event="Send: SYN"):
    payload = {
        "ip_src": ip_src,
        "port_src": 49152,
        "ip_dst": ip_dst,
        "port_dst": port_dst,
        "old_state": old_st,
        "new_state": new_st,
        "event": event
    }
    producer.produce('stare-conexiune', json.dumps(payload).encode('utf-8'))
    producer.poll(0)

print("--- 1. Simulare LAND Attack (IP Sursa == IP Destinatie) ---")
trimite_eveniment(ip_src="10.0.0.50", ip_dst="10.0.0.50", port_dst=80)
time.sleep(0.3)

print("--- 2. Simulare Stealth Scans (XMAS, NULL, FIN) ---")
trimite_eveniment(ip_src="10.0.0.77", port_dst=443, event="Recv: Stealth: XMAS")
trimite_eveniment(ip_src="10.0.0.78", port_dst=22, event="Recv: Stealth: NULL")
trimite_eveniment(ip_src="10.0.0.79", port_dst=8080, old_st="CLOSED", event="Recv: FIN")
time.sleep(0.3)

print("--- 3. Simulare Brute-Force pe portul SSH (22) ---")
for _ in range(16):
    trimite_eveniment(ip_src="10.0.0.88", ip_dst="192.168.1.10", port_dst=22, old_st="CLOSED", new_st="SYN_SENT", event="Send: SYN")
    time.sleep(0.01)

print("--- 4. Simulare Port Scan (25 porturi distincte) ---")
for port in range(1000, 1025):
    trimite_eveniment(ip_src="10.0.0.99", ip_dst="192.168.1.10", port_dst=port, old_st="CLOSED", new_st="SYN_SENT", event="Send: SYN")
    time.sleep(0.01)

print("--- 5. Simulare DDoS SYN cu IP Spoofing (155 surse diferite -> aceeasi tinta) ---")
for i in range(1, 156):
    trimite_eveniment(ip_src=f"172.16.0.{i}", ip_dst="192.168.1.1", port_dst=80, old_st="CLOSED", new_st="SYN_SENT", event="Send: SYN")
    time.sleep(0.005)

print("--- 6. Simulare ACK Flood (45 pachete ACK neasociate) ---")
for _ in range(45):
    trimite_eveniment(ip_src="10.0.0.66", port_dst=80, event="Recv: ACK")
    time.sleep(0.01)

print("--- 7. Simulare RST Storm (35 pachete RST) ---")
for _ in range(35):
    trimite_eveniment(ip_src="10.0.0.55", port_dst=80, event="Recv: RST")
    time.sleep(0.01)

producer.flush()
print("Simulare finalizată!")