#ifndef _PUBLISHER__H
#define _PUBLISHER__H

#include <librdkafka/rdkafka.h>
#include "parser.h"

typedef struct {
    rd_kafka_t *producer;
    char topic[128];
}metadata_publisher;

metadata_publisher *publisher_init (const char *bootstrap_servers, const char *topic_name);
int publisher_send_metadata (metadata_publisher *pub, const packet_metadata *metadata);
void publisher_destroy(metadata_publisher *pub);

#endif