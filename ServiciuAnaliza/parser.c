#include "parser.h"
#include <stdio.h>

int parse_packet(const unsigned char *payload, size_t len, packet_metadata *metadata)
{
    if (len < sizeof(struct ether_header))
    {
        return -1;
    }

    const struct ether_header *eth = (const struct ether_header *)payload;
    if (ntohs(eth->ether_type) != ETHERTYPE_IP)
    {
        return -2;
    }

    size_t offset = sizeof(struct ether_header);
    if (len < offset + sizeof(struct ip))
    {
        return -3;
    }
    const struct ip *ip_hdr = (const struct ip *)(payload + offset);
    inet_ntop(AF_INET, &(ip_hdr->ip_src), metadata->src_ip, INET_ADDRSTRLEN);
    inet_ntop(AF_INET, &(ip_hdr->ip_dst), metadata->dst_ip, INET_ADDRSTRLEN);

    metadata->protocol = ip_hdr->ip_p;
    metadata->total_len = (uint32_t)len;

    size_t ip_header_len = ip_hdr->ip_hl * 4;
    offset += ip_header_len;

    if (metadata->protocol == IPPROTO_TCP)
    {
        if (len < offset + sizeof(struct tcphdr))
        {
            return -4;
        }
        const struct tcphdr *tcp_hdr = (const struct tcphdr *)(payload + offset);
        metadata->src_port = ntohs(tcp_hdr->th_sport);
        metadata->dst_port = ntohs(tcp_hdr->th_dport);

        metadata->tcp_flags = ((const unsigned char*)tcp_hdr)[13];
    }
    else
    {
        if (metadata->protocol == IPPROTO_UDP)
        {
            if (len < offset + sizeof(struct udphdr))
            {
                return -4;
            }
            const struct udphdr *udp_hdr = (const struct udphdr *)(payload + offset);
            metadata->src_port = ntohs(udp_hdr->uh_sport);
            metadata->dst_port = ntohs(udp_hdr->uh_dport);
            metadata->tcp_flags = 0; 
        }
        else
        {
            metadata->src_port = 0;
            metadata->dst_port = 0;
            metadata->tcp_flags = 0;
        }
    }

    return 0;
}