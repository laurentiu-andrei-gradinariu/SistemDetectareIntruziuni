#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "publisher.h"

metadata_publisher *publisher_init (const char *bootstrap_servers, const char *topic_name)
{
    metadata_publisher *pub = malloc(sizeof(metadata_publisher));
    if (!pub)
    {
        fprintf(stderr, "Eroare la alocarea memoriei pentru publisher!\n");
        return NULL;
    }
    strncpy(pub->topic, topic_name, sizeof(pub->topic) - 1);
    pub->topic[sizeof(pub->topic) - 1] = '\0';

    rd_kafka_conf_t *conf = rd_kafka_conf_new();
    char errstr[512];

    if (rd_kafka_conf_set(conf, "bootstrap.servers", bootstrap_servers, errstr, sizeof(errstr)) != RD_KAFKA_CONF_OK)
    {
        fprintf(stderr, "Eroare la configurarea pentru producer Kafka: %s.\n", errstr);
        rd_kafka_conf_destroy(conf);
        free(pub);
        return NULL;
    }

    rd_kafka_conf_set(conf, "queue.buffering.max.messages", "500000", NULL, 0);
    rd_kafka_conf_set(conf, "queue.buffering.max.kbytes", "1048576", NULL, 0);
    rd_kafka_conf_set(conf, "linger.ms", "10", NULL, 0);
    rd_kafka_conf_set(conf, "batch.num.messages", "5000", NULL, 0);
    rd_kafka_conf_set(conf, "compression.codec", "lz4", NULL, 0);
    rd_kafka_conf_set(conf, "acks", "1", NULL, 0);

    pub->producer = rd_kafka_new(RD_KAFKA_PRODUCER, conf, errstr, sizeof(errstr));
    if (!pub->producer)
    {
        fprintf(stderr, "Eroare la creare producer Kafka: %s.\n", errstr);
        free(pub);
        return NULL;
    }

    return pub;
}

int publisher_send_metadata (metadata_publisher *pub, const packet_metadata *metadata)
    {
        if (!pub || !metadata || !pub->producer)
        {
            return -1;
        }
    
        char ep_src[64];
        char ep_dst[64];
        snprintf(ep_src, sizeof(ep_src), "%s:%u", metadata->src_ip, metadata->src_port);
        snprintf(ep_dst, sizeof(ep_dst), "%s:%u", metadata->dst_ip, metadata->dst_port);
    
        char part_key[128];
        if (strcmp(ep_src, ep_dst) < 0)
        {
            snprintf(part_key, sizeof(part_key), "%s <-> %s", ep_src, ep_dst);
        }
        else
        {
            snprintf(part_key, sizeof(part_key), "%s <-> %s", ep_dst, ep_src);
        }
    
        char json_payload[256];
        int json_len = snprintf(json_payload, sizeof(json_payload),
            "{\"ip_src\":\"%s\",\"ip_dst\":\"%s\",\"port_src\":%u,\"port_dst\":%u,\"protocol\":%u,\"tcp_flags\":%u,\"total_len\":%u}",
            metadata->src_ip,
            metadata->dst_ip,
            metadata->src_port,
            metadata->dst_port,
            metadata->protocol,
            metadata->tcp_flags,
            metadata->total_len
        );

        if (json_len < 0 || (size_t)json_len >= sizeof(json_payload))
        {
            return -2;
        }

        rd_kafka_resp_err_t err = rd_kafka_producev(
            pub->producer,
            RD_KAFKA_V_TOPIC(pub->topic),
            RD_KAFKA_V_KEY(part_key, strlen(part_key)),
            RD_KAFKA_V_VALUE(json_payload, (size_t)json_len),
            RD_KAFKA_V_MSGFLAGS(RD_KAFKA_MSG_F_COPY),
            RD_KAFKA_V_END
        );

        if (err == RD_KAFKA_RESP_ERR__QUEUE_FULL)
        {
            rd_kafka_poll(pub->producer, 10);
            err = rd_kafka_producev(
                pub->producer,
                RD_KAFKA_V_TOPIC(pub->topic),
                RD_KAFKA_V_KEY(part_key, strlen(part_key)),
                RD_KAFKA_V_VALUE(json_payload, (size_t)json_len),
                RD_KAFKA_V_MSGFLAGS(RD_KAFKA_MSG_F_COPY),
                RD_KAFKA_V_END
            );
        }

        if (err != RD_KAFKA_RESP_ERR_NO_ERROR)
        {
            return -3;
        }

        return 0;
    }

void publisher_destroy(metadata_publisher *pub)
{
    if (!pub)
    {
        return;
    }
    if (pub->producer)
    {
        rd_kafka_flush(pub->producer, 5000);
        rd_kafka_destroy(pub->producer);
    }

    free(pub);
}
