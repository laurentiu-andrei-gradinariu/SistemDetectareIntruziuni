#ifndef _PUBLISHER__H
#define _PUBLISHER__H

#include <stdint.h>
#include <librdkafka/rdkafka.h>

typedef struct {
    rd_kafka_t *producer;
    char topic[128];
} state_publisher;

state_publisher *publisher_init(const char *bootstrap_servers, const char *topic_name);
int publisher_send_state(state_publisher *pub, const char *ip_src, uint16_t port_src, const char *ip_dst, uint16_t port_dst, const char *old_state, const char *new_state, const char *event);
void publisher_destroy(state_publisher *pub);

#endif
