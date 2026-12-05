#include <stdio.h>
#include <stdlib.h>

#include "consumer.h"

kafka_consumer_t *consumer_init(const char *bootstrap_servers, const char *group_id, const char *topic_name)
{
    kafka_consumer_t *kc = malloc(sizeof(kafka_consumer_t));
    if (!kc)
    {
        fprintf(stderr, "Eroare la alocarea pentru kafka consumer!\n");
        return NULL;
    }

    rd_kafka_conf_t *conf = rd_kafka_conf_new();
    char errstr[512];

    rd_kafka_conf_set(conf, "bootstrap.servers", bootstrap_servers, NULL, 0);
    rd_kafka_conf_set(conf, "group.id", group_id, NULL, 0);
    rd_kafka_conf_set(conf, "auto.offset.reset", "earliest", NULL, 0);
    rd_kafka_conf_set(conf, "enable.auto.commit", "true", NULL, 0);
    rd_kafka_conf_set(conf, "auto.commit.interval.ms", "1000", NULL, 0);
    rd_kafka_conf_set(conf, "queued.min.messages", "100000", NULL, 0);
    rd_kafka_conf_set(conf, "fetch.message.max.bytes", "1048576", NULL, 0);

    rd_kafka_t *kafka_handle = rd_kafka_new(RD_KAFKA_CONSUMER, conf, errstr, sizeof(errstr));
    if (!kafka_handle)
    {
        fprintf(stderr, "Creare consumer esuata: %s!\n", errstr);
        free(kc);
        return NULL;
    }
    kc->consumer = kafka_handle;

    rd_kafka_poll_set_consumer(kc->consumer);
    kc->topics = rd_kafka_topic_partition_list_new(1);
    rd_kafka_topic_partition_list_add(kc->topics, topic_name, -1);

    if (rd_kafka_subscribe(kc->consumer, kc->topics) != RD_KAFKA_RESP_ERR_NO_ERROR)
    {
        fprintf(stderr, "Abonare esuata la topicul: %s.\n", topic_name);
        rd_kafka_topic_partition_list_destroy(kc->topics);
        rd_kafka_destroy(kc->consumer);
        free(kc);
        return NULL;
    }
    return kc;
}

rd_kafka_message_t *consumer_poll_message(kafka_consumer_t *consumer, int timeout_ms)
{
    if (!consumer)
    {
        return NULL;
    }
    return rd_kafka_consumer_poll(consumer->consumer, timeout_ms);
}

void consumer_destroy(kafka_consumer_t *consumer)
{
    if (!consumer)
    {
        return;
    }
    rd_kafka_consumer_close(consumer->consumer);
    rd_kafka_topic_partition_list_destroy(consumer->topics);
    rd_kafka_destroy(consumer->consumer);
    free(consumer);
}
