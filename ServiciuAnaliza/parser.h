#ifndef _PARSER_H
#define _PARSER_H

#include <arpa/inet.h>
#include <stdint.h>
#include <stddef.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <net/ethernet.h>

typedef struct {
    char src_ip[INET6_ADDRSTRLEN];
    char dst_ip[INET6_ADDRSTRLEN];
    uint16_t src_port;
    uint16_t dst_port;
    uint8_t protocol;
    uint8_t tcp_flags;
    uint32_t total_len;
} packet_metadata;

int parse_packet(const unsigned char *payload, size_t len, packet_metadata *metadata);

#endif
