#!/bin/bash
set -e

# Ne asiguram ca suntem in directorul unde se afla scriptul
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT_DIR"

LOG_DIR="$ROOT_DIR/logs"
mkdir -p "$LOG_DIR"

PIDS=()

# Functie de curatare: opreste toate serviciile cand dai Ctrl+C
cleanup() {
    echo -e "\n[STOP] Oprire tuturor serviciilor NIDS..."
    for pid in "${PIDS[@]}"; do
        if kill -0 "$pid" 2>/dev/null; then
            kill "$pid" 2>/dev/null || true
        fi
    done
    echo "[STOP] Toate procesele au fost inchise."
    exit 0
}
trap cleanup SIGINT SIGTERM

echo "=== 1. Compilare servicii C ==="
gcc ServiciuCaptura/serviciu_captura.c ServiciuCaptura/packet_handler.c \
    -o ServiciuCaptura/captura -lpcap -lrdkafka -lpthread

# Daca ai si ServiciuParsare in C, decomenteaza linia de mai jos:
# gcc ServiciuParsare/*.c -o ServiciuParsare/parsare -lrdkafka

gcc ServiciuGestiuneStari/main.c ServiciuGestiuneStari/connection_table.c \
    ServiciuGestiuneStari/deserialize.c ServiciuGestiuneStari/tcp_fsm.c \
    ServiciuGestiuneStari/consumer.c ServiciuGestiuneStari/publisher.c \
    -o ServiciuGestiuneStari/gestiune_stari -lrdkafka

echo "[OK] Compilare finalizata!"

echo "=== 2. Pornire servicii in fundal ==="

# 2.1 Serviciu Gestiune Stari (C)
./ServiciuGestiuneStari/gestiune_stari > "$LOG_DIR/gestiune_stari.log" 2>&1 &
PIDS+=($!)
echo "[PORNIT] ServiciuGestiuneStari (PID: $!) -> logs/gestiune_stari.log"

# 2.2 Serviciu Reguli (Python)
python3 -u ServiciuReguli/main.py > "$LOG_DIR/reguli.log" 2>&1 &
PIDS+=($!)
echo "[PORNIT] ServiciuReguli (PID: $!) -> logs/reguli.log"

# 2.3 Serviciu Alerta (Python)
python3 -u ServiciuAlerta/main.py > "$LOG_DIR/alerta.log" 2>&1 &
PIDS+=($!)
echo "[PORNIT] ServiciuAlerta (PID: $!) -> logs/alerta.log"

# 2.4 Serviciu Configurare GUI (PyQt6)
python3 ServiciuConfigurare/main_2.py > "$LOG_DIR/configurare.log" 2>&1 &
PIDS+=($!)
echo "[PORNIT] ServiciuConfigurare GUI (PID: $!) -> logs/configurare.log"

sleep 1

echo "=== 3. Pornire ServiciuCaptura (interactiv, necesita sudo) ==="
echo "Sfat: Poti urmari logurile in alt terminal cu: tail -f logs/*.log"
sudo ./ServiciuCaptura/captura

# Cand se inchide captura (ex: comanda STOP din GUI sau Ctrl+C), curatam restul
cleanup