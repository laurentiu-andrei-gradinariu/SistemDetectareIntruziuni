from datetime import datetime
import json
from typing import Callable
from kafka.errors import KafkaError
from PyQt6.QtWidgets import (
    QFormLayout,
    QGroupBox,
    QHBoxLayout,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)
from kafka_client import Producer


class CaptureTab(QWidget):
    def __init__(self, producer: Producer, set_status: Callable[[str], None]):
        super().__init__()
        self.producer = producer
        self.set_status = set_status
        self._build_ui()

    def _build_ui(self) -> None:
        layout = QVBoxLayout(self)

        ctrl_group = QGroupBox("Control captură")
        form_layout = QFormLayout(ctrl_group)

        self.bpf_input = QLineEdit("not (tcp port 9092 or tcp port 29092)")
        self.bpf_input.setPlaceholderText("ex: not (tcp port 9092 or tcp port 29092)")
        form_layout.addRow("Filtru BPF (anti-buclă):", self.bpf_input)

        btn_layout = QHBoxLayout()
        buttons = [
            ("START", "START"),
            ("PAUSE", "PAUSE"),
            ("RESUME", "RESUME"),
            ("STATUS", "STATUS"),
            ("STOP", "STOP"),
        ]
        for label, action in buttons:
            btn = QPushButton(label)
            btn.clicked.connect(lambda _checked=False, act=action: self._send_command(act))
            btn_layout.addWidget(btn)

        form_layout.addRow("Comenzi senzor:", btn_layout)
        layout.addWidget(ctrl_group)

        log_group = QGroupBox("Istoric comenzi trimise în sesiunea curentă")
        log_layout = QVBoxLayout(log_group)
        self.log_box = QTextEdit()
        self.log_box.setReadOnly(True)
        log_layout.addWidget(self.log_box)
        layout.addWidget(log_group)

    def _send_command(self, action: str) -> None:
        payload = {
            "action": action,
            "bpf_filter": self.bpf_input.text().strip(),
        }
        ts = datetime.now().strftime("%H:%M:%S")
        try:
            self.producer.send_message("control-captura", payload)
            self.log_box.append(f"[{ts}] TRIMIS -> {json.dumps(payload)}")
            self.set_status(f"Comanda '{action}' a fost trimisă către ServiciuCaptura.")
        except (KafkaError, OSError) as exc:
            self.log_box.append(f"[{ts}] EROARE ({action}): {exc}")
            self.set_status(f"Eroare Kafka: {exc}")
            QMessageBox.critical(self, "Eroare conexiune Kafka", f"Nu s-a putut trimite comanda:\n{exc}")