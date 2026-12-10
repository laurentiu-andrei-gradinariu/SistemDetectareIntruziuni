from collections import Counter
from datetime import datetime
from typing import Any, Callable, Dict, List

from kafka.errors import KafkaError
from matplotlib.backends.backend_qtagg import FigureCanvasQTAgg
from matplotlib.figure import Figure
from PyQt6.QtCore import Qt, QThread, pyqtSignal
from PyQt6.QtGui import QColor
from PyQt6.QtWidgets import (
    QComboBox,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QPushButton,
    QSplitter,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)
from kafka_client import create_alert_consumer


ATTACK_TYPES = [
    "LAND_ATTACK",
    "SYN_FLOOD",
    "DDOS_SYN_TARGET",
    "PORT_SCAN",
    "BRUTE_FORCE_PORT",
    "XMAS_SCAN",
    "NULL_SCAN",
    "FIN_SCAN",
    "ACK_FLOOD",
    "RST_STORM",
    "FIN_FLOOD",
    "INVALID_TCP_STATE",
]

ATTACK_COLORS = [
    "#7f1d1d",
    "#dc2626",
    "#991b1b",
    "#2563eb",
    "#7c3aed",
    "#0891b2",
    "#0d9488",
    "#0284c7",
    "#ea580c",
    "#d97706",
    "#ca8a04",
    "#4b5563",
]


class AlertListenerThread(QThread):
    alert_received = pyqtSignal(dict)
    status_signal = pyqtSignal(str)

    def __init__(self, bootstrap_servers: str = "localhost:9092", topic: str = "jurnale"):
        super().__init__()
        self.bootstrap_servers = bootstrap_servers
        self.topic = topic
        self._running = True

    def stop(self) -> None:
        self._running = False

    def run(self) -> None:
        consumer = None
        try:
            consumer = create_alert_consumer(self.bootstrap_servers, self.topic)
            self.status_signal.emit(f"Monitorizare live activă pe topicul '{self.topic}'.")
            while self._running:
                records = consumer.poll(timeout_ms=500)
                for _tp, messages in records.items():
                    for msg in messages:
                        if not self._running:
                            break
                        if isinstance(msg.value, dict):
                            self.alert_received.emit(msg.value)
        except (KafkaError, OSError) as exc:
            self.status_signal.emit(f"Eroare monitor alerte: {exc}")
        finally:
            if consumer is not None:
                consumer.close()


class AlertsTab(QWidget):
    def __init__(self, bootstrap_servers: str, set_status: Callable[[str], None]):
        super().__init__()
        self.bootstrap_servers = bootstrap_servers
        self.set_status = set_status
        self.listener: AlertListenerThread | None = None
        self.alerts_history: List[Dict[str, Any]] = []
        self.attack_counts: Counter[str] = Counter()

        self._build_ui()
        self._update_chart()

    def _build_ui(self) -> None:
        layout = QVBoxLayout(self)

        top_bar = QHBoxLayout()
        self.toggle_btn = QPushButton("Pornește Monitorizarea")
        self.toggle_btn.clicked.connect(self._toggle_monitoring)
        top_bar.addWidget(self.toggle_btn)

        top_bar.addWidget(QLabel("Filtru atac:"))
        self.filter_combo = QComboBox()
        self.filter_combo.addItems(["Toate"] + ATTACK_TYPES)
        self.filter_combo.currentTextChanged.connect(self._refresh_table)
        top_bar.addWidget(self.filter_combo)

        clear_btn = QPushButton("Curăță Datele")
        clear_btn.clicked.connect(self._clear_data)
        top_bar.addWidget(clear_btn)

        top_bar.addStretch()
        self.total_label = QLabel("Total alerte: 0")
        self.total_label.setStyleSheet("font-weight: bold;")
        top_bar.addWidget(self.total_label)
        layout.addLayout(top_bar)

        splitter = QSplitter(Qt.Orientation.Vertical)

        self.figure = Figure(figsize=(9, 3.0), dpi=100)
        self.ax = self.figure.add_subplot(111)
        self.canvas = FigureCanvasQTAgg(self.figure)
        splitter.addWidget(self.canvas)

        self.table = QTableWidget(0, 6)
        self.table.setHorizontalHeaderLabels(
            ["Timestamp", "Tip Atac", "IP Sursă", "Țintă (IP:Port)", "Valoare Măsurată", "Prag / Fereastră"]
        )
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        splitter.addWidget(self.table)

        splitter.setSizes([260, 320])
        layout.addWidget(splitter, 1)

    def _toggle_monitoring(self) -> None:
        if self.listener is not None and self.listener.isRunning():
            self.stop_monitoring()
        else:
            self.start_monitoring()

    def start_monitoring(self) -> None:
        if self.listener is not None and self.listener.isRunning():
            return
        self.listener = AlertListenerThread(self.bootstrap_servers, "jurnale")
        self.listener.alert_received.connect(self._on_alert_received)
        self.listener.status_signal.connect(self.set_status)
        self.listener.start()
        self.toggle_btn.setText("Oprește Monitorizarea")

    def stop_monitoring(self) -> None:
        if self.listener is not None:
            self.listener.stop()
            self.listener.wait(2000)
            self.listener = None
        self.toggle_btn.setText("Pornește Monitorizarea")
        self.set_status("Monitorizarea live a fost oprită.")

    def _on_alert_received(self, alert: Dict[str, Any]) -> None:
        record = dict(alert)
        if "timestamp" not in record:
            record["timestamp"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        attack_type = str(record.get("type", "NECUNOSCUT"))
        self.attack_counts[attack_type] += 1
        self.alerts_history.insert(0, record)
        self.alerts_history = self.alerts_history[:300]

        self._refresh_table()
        self._update_chart()

    def _refresh_table(self) -> None:
        selected_filter = self.filter_combo.currentText()
        visible_alerts = [
            a for a in self.alerts_history if selected_filter == "Toate" or a.get("type") == selected_filter
        ]
        self.total_label.setText(f"Total alerte: {len(visible_alerts)}")
        self.table.setRowCount(0)

        color_map = dict(zip(ATTACK_TYPES, ATTACK_COLORS))

        for row_idx, alert in enumerate(visible_alerts):
            self.table.insertRow(row_idx)
            atype = str(alert.get("type", "NECUNOSCUT"))

            ip_dst = alert.get("ip_dst", "")
            port_dst = alert.get("port_dst", "")
            target_str = f"{ip_dst}:{port_dst}" if ip_dst and port_dst else (str(ip_dst) if ip_dst else "-")

            if "unique_ports" in alert:
                measured = f"{alert['unique_ports']} porturi"
            elif "count" in alert:
                measured = f"{alert['count']} pachete"
            else:
                measured = str(alert.get("details", "1 pachet"))

            threshold_str = (
                f"{alert.get('threshold', '-')} / {alert.get('window_sec', '-')} s"
                if "threshold" in alert
                else "Regulă statică"
            )

            values = [
                str(alert.get("timestamp", "")),
                atype,
                str(alert.get("ip_src", "")),
                target_str,
                measured,
                threshold_str,
            ]
            for col_idx, val in enumerate(values):
                item = QTableWidgetItem(val)
                if col_idx == 1 and atype in color_map:
                    item.setBackground(QColor(color_map[atype]))
                    item.setForeground(QColor("#ffffff"))
                self.table.setItem(row_idx, col_idx, item)

    def _update_chart(self) -> None:
        self.ax.clear()
        counts = [self.attack_counts.get(cat, 0) for cat in ATTACK_TYPES]
        bars = self.ax.bar(ATTACK_TYPES, counts, color=ATTACK_COLORS, width=0.55)
        self.ax.set_title("Distribuția Atacurilor Detectate (Live)", fontsize=10, fontweight="bold")
        self.ax.set_ylabel("Număr alerte", fontsize=9)
        self.ax.tick_params(axis="x", rotation=22, labelsize=7.5)
        self.ax.set_ylim(0, max(max(counts) + 2, 5))

        for bar in bars:
            h = bar.get_height()
            if h > 0:
                self.ax.text(
                    bar.get_x() + bar.get_width() / 2.0,
                    h + 0.1,
                    f"{int(h)}",
                    ha="center",
                    va="bottom",
                    fontsize=8,
                    fontweight="bold",
                )
        self.figure.tight_layout()
        self.canvas.draw_idle()

    def _clear_data(self) -> None:
        self.alerts_history.clear()
        self.attack_counts.clear()
        self._refresh_table()
        self._update_chart()