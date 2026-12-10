import os
from kafka_config import KafkaConfig
from alert_processor import AlertProcessor


def main():
    log_path = os.getenv("ALERT_LOG_FILE", "alerts.log")
    bootstrap = os.getenv("KAFKA_BOOTSTRAP_SERVERS", "localhost:9092")

    processor = AlertProcessor(log_file=log_path)
    kafka = KafkaConfig(bootstrap_servers=bootstrap)

    kafka.init_consumer(
        topic="alerte",
        group_id="group-alert"
    )

    kafka.init_producer()

    try:
        for topic, payload in kafka.listen():
            enriched_alert = processor.process(payload)
            kafka.send_alert(topic="jurnale", alert_dict=enriched_alert)

    except KeyboardInterrupt:
        print("\nOprire Serviciu alerte")
    finally:
        kafka.close()


if __name__ == "__main__":
    main()