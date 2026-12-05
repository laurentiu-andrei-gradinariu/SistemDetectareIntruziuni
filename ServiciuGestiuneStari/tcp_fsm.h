#ifndef __TCP_FSM_H
#define __TCP_FSM_H

#include <stdint.h>

typedef enum {
    CLOSED = 0,
    LISTEN,
    SYN_SENT,
    SYN_RECVD,
    ESTABLISHED,
    FIN_WAIT_1,
    FIN_WAIT_2,
    CLOSE_WAIT,
    CLOSING,
    LAST_ACK,
    TIME_WAIT
} tcp_state;

typedef enum {
    UNKNOWN = 0,
    SEND_SYN,
    RECV_SYN_ACK,
    SEND_ACK,
    SEND_FIN,
    RECV_FIN_ACK,
    RECV_RST
} event;

event determine_event(uint8_t flags);
tcp_state next_state(tcp_state current_state, event e);

const char *state_to_str(tcp_state s);
const char *event_to_str(event e);

#endif