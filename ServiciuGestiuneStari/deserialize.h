#ifndef __PACKET_DESERIALIZE_H
#define __PACKET_DESERIALIZE_H

#include <stdint.h>

typedef struct {
    char ip_src[64];
    char ip_dst[64];
    uint16_t port_src;
    uint16_t port_dst;
    uint8_t protocol;
    uint8_t tcp_flags;
    uint32_t total_len;
} packet_metadata_t;

int deserialize_json_packet(const char *json_str, packet_metadata_t *pkt);

#endif