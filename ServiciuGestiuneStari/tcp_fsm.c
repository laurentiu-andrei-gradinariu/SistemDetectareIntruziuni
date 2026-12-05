#include "tcp_fsm.h"

event determine_event(uint8_t flags)
{
    int is_SYN = (flags & 0x02) != 0;
    int is_ACK = (flags & 0x10) != 0;
    int is_FIN = (flags & 0x01) != 0;
    int is_RST = (flags & 0x04) != 0;

    if (is_SYN && is_ACK)
    {
        return RECV_SYN_ACK;
    }
    if (is_SYN)
    {
        return SEND_SYN;
    }
    if (is_FIN && is_ACK)
    {
        return RECV_FIN_ACK;
    }
    if (is_FIN)
    {
        return SEND_FIN;
    }
    if (is_RST)
    {
        return RECV_RST;
    }
    if (is_ACK)
    {
        return SEND_ACK;
    }

    return UNKNOWN;
}

tcp_state next_state(tcp_state current_state, event e)
{
    switch (current_state)
    {
        case CLOSED:
            if (e == SEND_SYN)
                return SYN_SENT;
            break;
        
        case LISTEN:
            if (e == SEND_SYN)
                return SYN_SENT;
            if (e == RECV_SYN_ACK)
                return SYN_RECVD;
            break;

        case SYN_SENT:
            if (e == RECV_SYN_ACK || e == SEND_ACK)
                return ESTABLISHED;
            break;

        case SYN_RECVD:
            if (e == SEND_ACK)
                return ESTABLISHED;
            if (e == RECV_RST)
                return LISTEN;
            if (e == SEND_FIN)
                return FIN_WAIT_1;
            break;

        case ESTABLISHED:
            if (e == SEND_FIN)
                return FIN_WAIT_1;
            if (e == RECV_FIN_ACK)
                return CLOSE_WAIT;
            if (e == RECV_RST)
                return CLOSED;
            break;

        case CLOSE_WAIT:
            if (e == SEND_FIN || e == RECV_FIN_ACK)
                return LAST_ACK;
            if (e == RECV_RST)
                return CLOSED;
            break;

        case LAST_ACK:
            if (e == SEND_ACK || e == RECV_RST)
                return CLOSED;
            break;

        case FIN_WAIT_1:
            if (e == SEND_ACK)
                return FIN_WAIT_2;
            if (e == SEND_FIN)
                return CLOSING;
            if (e == RECV_FIN_ACK)
                return TIME_WAIT;
            break;

        case FIN_WAIT_2:
            if (e == SEND_FIN || e == SEND_ACK || e == RECV_FIN_ACK)
                return TIME_WAIT;
            break;

        case CLOSING:
            if (e == SEND_ACK)
                return TIME_WAIT;
            break;

        case TIME_WAIT:
            break;

        default:
            break;
    }

    return current_state;
}


const char *state_to_str(tcp_state s)
{
    switch (s)
    {
        case CLOSED:
            return "CLOSED";
        case LISTEN:
            return "LISTEN";
        case SYN_SENT:
            return "SYN_SENT";
        case SYN_RECVD:
           return "SYN_RECVD";
        case ESTABLISHED:
         return "ESTABLISHED";
        case FIN_WAIT_1:
          return "FIN_WAIT_1";
        case FIN_WAIT_2:
          return "FIN_WAIT_2";
        case CLOSE_WAIT:
          return "CLOSE_WAIT";
        case CLOSING:
            return "CLOSING";
        case LAST_ACK:
            return "LAST_ACK";
        case TIME_WAIT:
           return "TIME_WAIT";
        default:
            return "UNKNOWN";
    }
}

const char *event_to_str(event e)
{
    switch (e)
    {
        case SEND_SYN:
            return "Send: SYN";
        case RECV_SYN_ACK:
            return "Recv: SYN,ACK";
        case SEND_ACK:
            return "Send: ACK";
        case SEND_FIN:
            return "Send: FIN";
        case RECV_FIN_ACK:
            return "Recv: FIN,ACK";
        case RECV_RST:
            return "Recv: RST";
        default:
            return "UNKNOWN";
    }
}