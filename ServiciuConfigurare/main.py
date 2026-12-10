import sys
from PyQt6.QtWidgets import (
    QApplication,
    QMainWindow,
    QStatusBar,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)
from kafka_client import Producer
from tab_rules import RulesTab
from tab_capture import CaptureTab
from tab_alerts import AlertsTab
from tab_packets import PacketsTab


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()

        self.bootstrap_servers = "localhost:9092"
        self.producer = Producer(self.bootstrap_servers)

        self.setWindowTitle("Consolă de Administrare și Monitorizare")
        self.resize(1000, 680)

        central_widget = QWidget()
        self.setCentralWidget(central_widget)
        layout = QVBoxLayout(central_widget)

        self.tabs = QTabWidget()
        layout.addWidget(self.tabs)

        self.status_bar = QStatusBar()
        self.setStatusBar(self.status_bar)
        self.status_bar.showMessage("Sistem pregătit")

        self.rules_tab = RulesTab(self.producer, self.status_bar.showMessage)
        self.tabs.addTab(self.rules_tab, "Praguri Detecție")

        self.capture_tab = CaptureTab(self.producer, self.status_bar.showMessage)
        self.tabs.addTab(self.capture_tab, "Control Captură")

        self.alerts_tab = AlertsTab(self.bootstrap_servers, self.status_bar.showMessage)
        self.tabs.addTab(self.alerts_tab, "Monitor Alerte")

        self.packets_tab = PacketsTab(
            self.bootstrap_servers, self.status_bar.showMessage, topic="packet-metadata"
        )
        self.tabs.addTab(self.packets_tab, "Monitor Pachete")

    def closeEvent(self, event) -> None:
        self.alerts_tab.stop_monitoring()
        self.packets_tab.stop_capture()
        self.producer.close()
        super().closeEvent(event)


def main():
    app = QApplication(sys.argv)
    window = MainWindow()
    window.show()
    sys.exit(app.exec())


if __name__ == "__main__":
    main()