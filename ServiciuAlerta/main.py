from kafka_config import KafkaConfig
from alert_processor import AlertProcessor

def main():
    processor = AlertProcessor(log_file = "alerts.log")
    kafka = KafkaConfig(bootstrap_servers = "localhost:9092")

    kafka.init_consumer(
        topic = "alerte",
        group_id = "group-alert"
    )

    kafka.init_producer()

    try:
        for topic, payload in kafka.listen():
            enriched_alert = processor.process(payload)
            kafka.send_alert(topic = "jurnale", alert_dict = enriched_alert)

    except KeyboardInterrupt:
        print("\nOprire Serviciu alerte")
    finally:
        kafka.close()

if __name__ == "__main__":
    main()