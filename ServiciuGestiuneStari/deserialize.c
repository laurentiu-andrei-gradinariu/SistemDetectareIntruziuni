#include <stdio.h>
#include <string.h>

#include "deserialize.h"

int deserialize_json_packet(const char *json_str, packet_metadata_t *pkt)
{
    if (!json_str || !pkt)
    {
        return 0;
    }

    unsigned int port_s, port_d, proto, tcp_f, total_l;

    int data = sscanf(json_str, "{\"ip_src\":\"%63[^\"]\",\"ip_dst\":\"%63[^\"]\",\"port_src\":%u,\"port_dst\":%u,\"protocol\":%u,\"tcp_flags\":%u,\"total_len\":%u}",
        pkt->ip_src,
        pkt->ip_dst,
        &port_s,
        &port_d,
        &proto,
        &tcp_f,
        &total_l
    );

    if (data != 7)
    {
        return 0;
    }

    pkt -> port_src = (uint16_t)port_s;
    pkt -> port_dst = (uint16_t)port_d;
    pkt -> protocol = (uint8_t)proto;
    pkt -> tcp_flags = (uint8_t)tcp_f;
    pkt -> total_len = (uint32_t)total_l;

    return 1;
}
