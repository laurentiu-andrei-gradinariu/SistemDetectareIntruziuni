#ifndef __PACKET_HANDLER
#define __PACKET_HANDLER

#include <signal.h>

#include <pcap.h>
#include <librdkafka/rdkafka.h>

extern volatile sig_atomic_t g_paused;

void packet_handler(u_char *user_data, const struct pcap_pkthdr *header, const u_char *packet);

#endif