from datetime import datetime
import json
from typing import Any, Callable, Dict, List

from kafka.errors import KafkaError
from PyQt6.QtCore import QAbstractTableModel, QModelIndex, Qt, QThread, pyqtSignal
from PyQt6.QtGui import QColor, QFont
from PyQt6.QtWidgets import (
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QPushButton,
    QSplitter,
    QTableView,
    QTextEdit,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)
from kafka_client import create_packet_metadata_consumer


PROTOCOL_COLORS: Dict[str, QColor] = {
    "TCP": QColor("#e7e6ff"),
    "UDP": QColor("#daeeff"),
    "ICMP": QColor("#fce0ff"),
    "ARP": QColor("#faf0d7"),
    "OTHER": QColor("#f3f4f6"),
}
RST_COLOR = QColor("#fee2e2")
TEXT_COLOR = QColor("#111827")


def normalize_packet_json(data: Dict[str, Any]) -> Dict[str, Any]:
    """Normalizeaza campurile JSON primite de la ServiciuAnaliza pentru afisare stil Wireshark."""
    ip_src = str(data.get("ip_src") or data.get("src_ip") or "-")
    ip_dst = str(data.get("ip_dst") or data.get("dst_ip") or "-")
    port_src = data.get("port_src") if data.get("port_src") is not None else data.get("src_port")
    port_dst = data.get("port_dst") if data.get("port_dst") is not None else data.get("dst_port")

    proto_raw = data.get("protocol") or data.get("proto") or "TCP"
    proto_map = {6: "TCP", "6": "TCP", 17: "UDP", "17": "UDP", 1: "ICMP", "1": "ICMP"}
    protocol = proto_map.get(proto_raw, str(proto_raw).upper())

    length = data.get("total_len") or data.get("length") or data.get("packet_len") or data.get("caplen") or "-"
    flags = data.get("flags") or data.get("tcp_flags") or ""
    seq = data.get("seq") or data.get("seq_num")
    ack = data.get("ack") or data.get("ack_num")
    win = data.get("window") or data.get("win")

    if port_src is not None and port_dst is not None:
        parts = [f"{port_src} -> {port_dst}"]
        if flags:
            parts.append(f"[{flags}]")
        if seq is not None:
            parts.append(f"Seq={seq}")
        if ack is not None:
            parts.append(f"Ack={ack}")
        if win is not None:
            parts.append(f"Win={win}")
        summary = " ".join(parts)
    else:
        summary = str(data.get("info") or data.get("event") or f"Pachet {protocol}")

    return {
        "src": ip_src,
        "dst": ip_dst,
        "port_src": port_src,
        "port_dst": port_dst,
        "protocol": protocol,
        "length": str(length),
        "flags": str(flags),
        "summary": summary,
        "raw_json": data,
    }


class PacketTableModel(QAbstractTableModel):
    """Model virtual: pastreaza toate pachetele in memorie, dar randeaza doar randurile vizibile."""

    HEADERS = ["Nr.", "Timp", "Sursă", "Destinație", "Protocol", "Lungime", "Info"]

    def __init__(self):
        super().__init__()
        self._rows: List[Dict[str, Any]] = []

    def rowCount(self, parent: QModelIndex = QModelIndex()) -> int:
        return 0 if parent.isValid() else len(self._rows)

    def columnCount(self, parent: QModelIndex = QModelIndex()) -> int:
        return 0 if parent.isValid() else len(self.HEADERS)

    def headerData(self, section: int, orientation: Qt.Orientation, role: int = Qt.ItemDataRole.DisplayRole) -> Any:
        if role == Qt.ItemDataRole.DisplayRole and orientation == Qt.Orientation.Horizontal:
            return self.HEADERS[section]
        return None

    def data(self, index: QModelIndex, role: int = Qt.ItemDataRole.DisplayRole) -> Any:
        if not index.isValid():
            return None
        pkt = self._rows[index.row()]
        col = index.column()

        if role == Qt.ItemDataRole.DisplayRole:
            if col == 0:
                return str(pkt["no"])
            if col == 1:
                return pkt["time"]
            if col == 2:
                return pkt["src"]
            if col == 3:
                return pkt["dst"]
            if col == 4:
                return pkt["protocol"]
            if col == 5:
                return pkt["length"]
            if col == 6:
                return pkt["summary"]

        elif role == Qt.ItemDataRole.BackgroundRole:
            if "RST" in pkt["flags"].upper():
                return RST_COLOR
            return PROTOCOL_COLORS.get(pkt["protocol"], PROTOCOL_COLORS["OTHER"])

        elif role == Qt.ItemDataRole.ForegroundRole:
            return TEXT_COLOR

        return None

    def append_packets(self, new_packets: List[Dict[str, Any]]) -> None:
        if not new_packets:
            return
        first = len(self._rows)
        last = first + len(new_packets) - 1
        self.beginInsertRows(QModelIndex(), first, last)
        self._rows.extend(new_packets)
        self.endInsertRows()

    def set_packets(self, packets: List[Dict[str, Any]]) -> None:
        self.beginResetModel()
        self._rows = list(packets)
        self.endResetModel()

    def get_packet(self, row: int) -> Dict[str, Any] | None:
        if 0 <= row < len(self._rows):
            return self._rows[row]
        return None


class PacketListenerThread(QThread):
    packets_batch_received = pyqtSignal(list)
    status_signal = pyqtSignal(str)

    def __init__(self, bootstrap_servers: str = "localhost:9092", topic: str = "packet-metadata"):
        super().__init__()
        self.bootstrap_servers = bootstrap_servers
        self.topic = topic
        self._running = True

    def stop(self) -> None:
        self._running = False

    def run(self) -> None:
        consumer = None
        try:
            consumer = create_packet_metadata_consumer(self.bootstrap_servers, self.topic)
            self.status_signal.emit(f"Inspector pachete activ pe topicul '{self.topic}'.")
            while self._running:
                records = consumer.poll(timeout_ms=250, max_records=250)
                batch: List[Dict[str, Any]] = []
                for _tp, messages in records.items():
                    for msg in messages:
                        if not self._running:
                            break
                        if isinstance(msg.value, dict):
                            batch.append(msg.value)
                if batch:
                    self.packets_batch_received.emit(batch)
        except (KafkaError, OSError) as exc:
            self.status_signal.emit(f"Eroare inspector pachete: {exc}")
        finally:
            if consumer is not None:
                consumer.close()


class PacketsTab(QWidget):
    def __init__(self, bootstrap_servers: str, set_status: Callable[[str], None], topic: str = "packet-metadata"):
        super().__init__()
        self.bootstrap_servers = bootstrap_servers
        self.set_status = set_status
        self.topic = topic
        self.listener: PacketListenerThread | None = None
        self.all_packets: List[Dict[str, Any]] = []
        self.packet_counter = 0

        self._build_ui()

    def _build_ui(self) -> None:
        layout = QVBoxLayout(self)

        top_bar = QHBoxLayout()
        self.toggle_btn = QPushButton("Pornește Inspectorul")
        self.toggle_btn.clicked.connect(self._toggle_capture)
        top_bar.addWidget(self.toggle_btn)

        clear_btn = QPushButton("Curăță Pachetele")
        clear_btn.clicked.connect(self._clear_packets)
        top_bar.addWidget(clear_btn)

        top_bar.addWidget(QLabel("Filtru (IP / Port / Protocol / Flag):"))
        self.filter_input = QLineEdit()
        self.filter_input.setPlaceholderText("ex: TCP, 192.168.1.1, SYN, 80...")
        self.filter_input.textChanged.connect(self._apply_filter)
        top_bar.addWidget(self.filter_input, 1)

        self.count_label = QLabel("Pachete afișate: 0")
        self.count_label.setStyleSheet("font-weight: bold;")
        top_bar.addWidget(self.count_label)
        layout.addLayout(top_bar)

        splitter = QSplitter(Qt.Orientation.Vertical)

        # 1. Tabel virtual (QTableView) — randeaza instantaneu zeci de mii de pachete
        self.model = PacketTableModel()
        self.table = QTableView()
        self.table.setModel(self.model)
        self.table.verticalHeader().setVisible(False)
        self.table.verticalHeader().setDefaultSectionSize(22)
        self.table.setSelectionBehavior(QTableView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QTableView.SelectionMode.SingleSelection)

        header = self.table.horizontalHeader()
        header.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        header.setSectionResizeMode(6, QHeaderView.ResizeMode.Stretch)
        self.table.setColumnWidth(0, 65)   # Nr.
        self.table.setColumnWidth(1, 95)   # Timp
        self.table.setColumnWidth(2, 130)  # Sursa
        self.table.setColumnWidth(3, 130)  # Destinatie
        self.table.setColumnWidth(4, 70)   # Protocol
        self.table.setColumnWidth(5, 70)   # Lungime

        self.table.selectionModel().selectionChanged.connect(self._on_packet_selected)
        splitter.addWidget(self.table)

        # 2. Arbore detalii straturi
        self.tree = QTreeWidget()
        self.tree.setHeaderLabel("Detalii Pachet (Selectează un rând din tabel)")
        splitter.addWidget(self.tree)

        # 3. JSON complet formatat
        self.json_view = QTextEdit()
        self.json_view.setReadOnly(True)
        mono_font = QFont("Courier New", 10)
        mono_font.setStyleHint(QFont.StyleHint.Monospace)
        self.json_view.setFont(mono_font)
        splitter.addWidget(self.json_view)

        splitter.setSizes([260, 180, 140])
        layout.addWidget(splitter, 1)

    def _toggle_capture(self) -> None:
        if self.listener is not None and self.listener.isRunning():
            self.stop_capture()
        else:
            self.start_capture()

    def start_capture(self) -> None:
        if self.listener is not None and self.listener.isRunning():
            return
        self.listener = PacketListenerThread(self.bootstrap_servers, self.topic)
        self.listener.packets_batch_received.connect(self._on_packets_batch)
        self.listener.status_signal.connect(self.set_status)
        self.listener.start()
        self.toggle_btn.setText("Oprește Inspectorul")

    def stop_capture(self) -> None:
        if self.listener is not None:
            self.listener.stop()
            self.listener.wait(2000)
            self.listener = None
        self.toggle_btn.setText("Pornește Inspectorul")
        self.set_status("Inspectorul de pachete a fost oprit.")

    def _matches_filter(self, pkt: Dict[str, Any], query: str) -> bool:
        if not query:
            return True
        haystack = f"{pkt['src']} {pkt['dst']} {pkt['protocol']} {pkt['summary']}".lower()
        return query in haystack

    def _on_packets_batch(self, payloads: List[Dict[str, Any]]) -> None:
        query = self.filter_input.text().strip().lower()
        visible_batch: List[Dict[str, Any]] = []
        now_fallback = datetime.now().strftime("%H:%M:%S.%f")[:-3]

        for payload in payloads:
            self.packet_counter += 1
            pkt = normalize_packet_json(payload)
            pkt["no"] = self.packet_counter
            pkt["time"] = str(payload.get("timestamp") or now_fallback)
            self.all_packets.append(pkt)

            if self._matches_filter(pkt, query):
                visible_batch.append(pkt)

        if visible_batch:
            self.model.append_packets(visible_batch)
            self.count_label.setText(f"Pachete afișate: {self.model.rowCount()}")

    def _apply_filter(self) -> None:
        query = self.filter_input.text().strip().lower()
        if not query:
            self.model.set_packets(self.all_packets)
        else:
            filtered = [pkt for pkt in self.all_packets if self._matches_filter(pkt, query)]
            self.model.set_packets(filtered)
        self.count_label.setText(f"Pachete afișate: {self.model.rowCount()}")

    def _on_packet_selected(self) -> None:
        indexes = self.table.selectionModel().selectedRows()
        if not indexes:
            return
        pkt = self.model.get_packet(indexes[0].row())
        if not pkt:
            return

        raw_json = pkt["raw_json"]
        self.tree.clear()

        frame_item = QTreeWidgetItem(
            [f"Frame {pkt['no']}: {pkt['length']} bytes captured at {pkt['time']}"]
        )
        self.tree.addTopLevelItem(frame_item)

        ip_item = QTreeWidgetItem([f"Internet Protocol, Src: {pkt['src']}, Dst: {pkt['dst']}"])
        ip_item.addChild(QTreeWidgetItem([f"Source IP: {pkt['src']}"]))
        ip_item.addChild(QTreeWidgetItem([f"Destination IP: {pkt['dst']}"]))
        if "ttl" in raw_json:
            ip_item.addChild(QTreeWidgetItem([f"TTL: {raw_json['ttl']}"]))
        self.tree.addTopLevelItem(ip_item)
        ip_item.setExpanded(True)

        if pkt["port_src"] is not None or pkt["port_dst"] is not None:
            l4_item = QTreeWidgetItem(
                [f"{pkt['protocol']}, Src Port: {pkt['port_src']}, Dst Port: {pkt['port_dst']}"]
            )
            l4_item.addChild(QTreeWidgetItem([f"Source Port: {pkt['port_src']}"]))
            l4_item.addChild(QTreeWidgetItem([f"Destination Port: {pkt['port_dst']}"]))
            if pkt["flags"]:
                l4_item.addChild(QTreeWidgetItem([f"Flags: [{pkt['flags']}]"]))
            for extra_key in ("seq", "seq_num", "ack", "ack_num", "window", "win", "payload_len"):
                if extra_key in raw_json:
                    l4_item.addChild(QTreeWidgetItem([f"{extra_key}: {raw_json[extra_key]}"]))
            self.tree.addTopLevelItem(l4_item)
            l4_item.setExpanded(True)

        self.json_view.setPlainText(json.dumps(raw_json, indent=2, ensure_ascii=False))

    def _clear_packets(self) -> None:
        self.all_packets.clear()
        self.packet_counter = 0
        self.model.set_packets([])
        self.tree.clear()
        self.json_view.clear()
        self.count_label.setText("Pachete afișate: 0")