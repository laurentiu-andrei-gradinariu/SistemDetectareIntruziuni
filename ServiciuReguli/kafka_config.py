from kafka import KafkaConsumer
from kafka import KafkaProducer
import json
from typing import Dict, Any


class KafkaConfig:
    def __init__(self, bootstrap_servers: str = "localhost:9092"):
        self.bootstrap_servers = bootstrap_servers
        self.consumer: KafkaConsumer = None
        self.producer: KafkaProducer = None

    def init_consumer(self, topics: str, group_id: str) -> None:
        self.consumer = KafkaConsumer(
            *topics,
            bootstrap_servers = self.bootstrap_servers,
            group_id = group_id,
            auto_offset_reset = "latest",
            value_deserializer = lambda m: json.loads(m.decode("utf-8"))
        )

    def init_producer(self) -> None:
        self.producer = KafkaProducer (
            bootstrap_servers = self.bootstrap_servers,
            value_serializer = lambda v: json.dumps(v).encode("utf-8")
        )

    def send_alert(self, topic: str, alert_dict: Dict[str, Any]) -> None:
        if self.producer:
            self.producer.send(topic, value = alert_dict)
            self.producer.flush()

    def listen(self):
        if not self.consumer:
            raise RuntimeError("KafkaConsumer nu a fost initializat!")

        for message in self.consumer:
            yield message.topic, message.value

    def close(self) -> None:
        if self.consumer:
            self.consumer.close()
        if self.producer:
            self.producer.close()