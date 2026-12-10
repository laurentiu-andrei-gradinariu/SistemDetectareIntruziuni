import json
from config import RuleConfig
from rules import RuleEngine
from kafka_config import KafkaConfig
import os

def main():
    config = RuleConfig()
    rule_engine = RuleEngine(config)

    bootstrap = os.getenv("KAFKA_BOOTSTRAP_SERVERS", "localhost:9092")
    kafka = KafkaConfig(bootstrap_servers=bootstrap)
    kafka.init_consumer(
        topics = ["stare-conexiune", "config-reguli"],
        group_id = "group-rules"
    )
    kafka.init_producer()

    try:
        for topic, payload in kafka.listen():
            if topic == "stare-conexiune":
                alerts = rule_engine.process_event(payload)
                for alert in alerts:
                    print(f"[ALERTA] {json.dumps(alert)}")
                    kafka.send_alert("alerte", alert)
            elif topic == "config-reguli":
                try:
                    new_cfg = RuleConfig(**payload)
                    rule_engine.update_config(new_cfg)
                except TypeError as exc:
                    print(f"[EROARE CONFIG] Payload invalid: {exc}")

    except KeyboardInterrupt:
        print("Oprire RuleEngine...")
    finally:
        kafka.close()


if __name__ == "__main__":
    main()