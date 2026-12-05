#ifndef _CONSUMER__H
#define _CONSUMER__H

#include <librdkafka/rdkafka.h>

typedef struct {
    rd_kafka_t *consumer;
    rd_kafka_topic_partition_list_t *topics;
}kafka_consumer_t;

kafka_consumer_t *consumer_init(const char *bootstrap_servers, const char *group_id, const char *topic_name);
rd_kafka_message_t *consumer_poll_message(kafka_consumer_t *consumer, int timeout_ms);
void consumer_destroy(kafka_consumer_t *consumer);

#endif