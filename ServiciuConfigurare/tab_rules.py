import json
from typing import Callable
from kafka.errors import KafkaError
from PyQt6.QtWidgets import (
    QDoubleSpinBox,
    QFormLayout,
    QGroupBox,
    QHBoxLayout,
    QMessageBox,
    QPushButton,
    QSpinBox,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)
from kafka_client import Producer


class RulesTab(QWidget):
    def __init__(self, producer: Producer, set_status: Callable[[str], None]):
        super().__init__()
        self.producer = producer
        self.set_status = set_status
        self._build_ui()
        self._update_preview()

    def _build_ui(self) -> None:
        main_layout = QHBoxLayout(self)

        form_group = QGroupBox("Configurare Praguri Detecție (RuleConfig)")
        form_layout = QFormLayout(form_group)

        self.syn_spin = self._create_int_spin(default=50, minimum=1, maximum=100000)
        self.port_spin = self._create_int_spin(default=20, minimum=1, maximum=65535)
        self.ack_spin = self._create_int_spin(default=40, minimum=1, maximum=100000)
        self.rst_spin = self._create_int_spin(default=30, minimum=1, maximum=100000)
        self.fin_spin = self._create_int_spin(default=40, minimum=1, maximum=100000)
        self.brute_spin = self._create_int_spin(default=15, minimum=1, maximum=10000)
        self.ddos_spin = self._create_int_spin(default=150, minimum=1, maximum=500000)

        self.window_spin = QDoubleSpinBox()
        self.window_spin.setRange(0.5, 3600.0)
        self.window_spin.setSingleStep(0.5)
        self.window_spin.setDecimals(1)
        self.window_spin.setValue(5.0)
        self.window_spin.setSuffix(" s")
        self.window_spin.valueChanged.connect(self._update_preview)

        form_layout.addRow("SYN Flood (pachete):", self.syn_spin)
        form_layout.addRow("DDoS SYN TARGET (pachete / tinta):", self.ddos_spin)
        form_layout.addRow("Port Scan (porturi unice):", self.port_spin)
        form_layout.addRow("Brute-Force Port (Incercari / Port)", self.brute_spin)
        form_layout.addRow("ACK Flood (pachete):", self.ack_spin)
        form_layout.addRow("RST Storm (pachete):", self.rst_spin)
        form_layout.addRow("FIN Flood (pachete):", self.fin_spin)
        form_layout.addRow("Fereastră glisantă:", self.window_spin)

        btn_layout = QHBoxLayout()
        self.apply_btn = QPushButton("Aplică Pragurile (Kafka)")
        self.reset_btn = QPushButton("Valori Implicite")
        self.apply_btn.clicked.connect(self._publish_config)
        self.reset_btn.clicked.connect(self._reset_defaults)
        btn_layout.addWidget(self.apply_btn)
        btn_layout.addWidget(self.reset_btn)
        form_layout.addRow(btn_layout)

        preview_group = QGroupBox("Mesaj JSON -> topic 'config-reguli'")
        preview_layout = QVBoxLayout(preview_group)
        self.preview_box = QTextEdit()
        self.preview_box.setReadOnly(True)
        preview_layout.addWidget(self.preview_box)

        main_layout.addWidget(form_group, 3)
        main_layout.addWidget(preview_group, 2)

    def _create_int_spin(self, default: int, minimum: int, maximum: int) -> QSpinBox:
        spin = QSpinBox()
        spin.setRange(minimum, maximum)
        spin.setValue(default)
        spin.valueChanged.connect(self._update_preview)
        return spin

    def _build_payload(self) -> dict:
        return {
            "syn_flood_threshold": self.syn_spin.value(),
            "port_scan_threshold": self.port_spin.value(),
            "ack_flood_threshold": self.ack_spin.value(),
            "rst_storm_threshold": self.rst_spin.value(),
            "fin_flood_threshold": self.fin_spin.value(),
            "brute_force_threshold": self.brute_spin.value(),
            "ddos_syn_target_threshold": self.ddos_spin.value(),
            "time_window": round(self.window_spin.value(), 2),
        }

    def _update_preview(self) -> None:
        self.preview_box.setPlainText(json.dumps(self._build_payload(), indent=2))

    def _reset_defaults(self) -> None:
        self.syn_spin.setValue(50)
        self.port_spin.setValue(20)
        self.ack_spin.setValue(40)
        self.rst_spin.setValue(30)
        self.fin_spin.setValue(40)
        self.brute_spin.setValue(15)
        self.ddos_spin.setValue(150)
        self.window_spin.setValue(5.0)
        self.set_status("Valorile implicite au fost restaurate în formular.")

    def _publish_config(self) -> None:
        payload = self._build_payload()
        try:
            self.producer.send_message("config-reguli", payload)
            self.set_status("Configuratia a fost setata.")
        except (KafkaError, OSError) as exc:
            self.set_status(f"Eroare Kafka: {exc}")
            QMessageBox.critical(self, "Eroare conexiune Kafka", f"Nu s-a putut trimite mesajul:\n{exc}")