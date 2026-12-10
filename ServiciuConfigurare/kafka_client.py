import json
import uuid
from typing import Any, Dict
from kafka import KafkaConsumer, KafkaProducer
from kafka.errors import KafkaError


class Producer:
    def __init__(self, bootstrap_servers: str = "localhost:9092"):
        self.bootstrap_servers = bootstrap_servers
        self.producer: KafkaProducer | None = None

    def connect(self) -> None:
        if self.producer is None:
            self.producer = KafkaProducer(
                bootstrap_servers=self.bootstrap_servers,
                value_serializer=lambda v: json.dumps(v).encode("utf-8"),
                request_timeout_ms=3000,
                max_block_ms=3000,
            )

    def send_message(self, topic: str, payload: Dict[str, Any]) -> None:
        self.connect()
        assert self.producer is not None
        future = self.producer.send(topic, value=payload)
        future.get(timeout=3)
        self.producer.flush()

    def close(self) -> None:
        if self.producer is not None:
            self.producer.close()
            self.producer = None


def create_packet_metadata_consumer(
    bootstrap_servers: str = "localhost:9092", topic: str = "packet-metadata"
) -> KafkaConsumer:
    return KafkaConsumer(
        topic,
        bootstrap_servers=bootstrap_servers,
        group_id=f"group-wireshark-{uuid.uuid4().hex[:8]}",
        auto_offset_reset="latest",
        enable_auto_commit=False,
        value_deserializer=lambda m: json.loads(m.decode("utf-8")),
    )

def create_alert_consumer(
    bootstrap_servers: str = "localhost:9092", topic: str = "jurnale"
) -> KafkaConsumer:
    return KafkaConsumer(
        topic,
        bootstrap_servers=bootstrap_servers,
        group_id=f"group-gui-{uuid.uuid4().hex[:8]}",
        auto_offset_reset="latest",
        enable_auto_commit=False,
        value_deserializer=lambda m: json.loads(m.decode("utf-8")),
    )