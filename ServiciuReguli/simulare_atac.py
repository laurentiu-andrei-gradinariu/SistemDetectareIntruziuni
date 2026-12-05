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
time.sleep(0.5)

print("--- 2. Simulare Xmas Scan ---")
trimite_eveniment(ip_src="10.0.0.77", port_dst=443, event="Recv: Stealth: XMAS")
time.sleep(0.5)

print("--- 3. Simulare ACK Flood (45 pachete ACK neasociate) ---")
for _ in range(45):
    trimite_eveniment(ip_src="10.0.0.66", port_dst=80, event="Recv: ACK")
    time.sleep(0.01)

print("--- 4. Simulare RST Storm (35 pachete RST) ---")
for _ in range(35):
    trimite_eveniment(ip_src="10.0.0.55", port_dst=80, event="Recv: RST")
    time.sleep(0.01)

producer.flush()
print("Simulare finalizată!")