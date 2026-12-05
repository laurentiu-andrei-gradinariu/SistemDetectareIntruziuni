#include <stdio.h>
#include <signal.h>

#include "consumer.h"
#include "parser.h"
#include "publisher.h"

int main(void)
{
    kafka_consumer_t *kc = consumer_init("localhost:9092", "grup", "raw-packets");
    if (!kc)
    {
        fprintf(stderr, "Nu s-a putut initializa consumer-ul\n");
        return 1;
    }

    metadata_publisher *pub = publisher_init("localhost:9092", "packet-metadata");
    if (!pub)
    {
        fprintf(stderr, "Nu s-a putut initializa publisher-ul\n");
        return 1;
    }

    while (1)
    {
        rd_kafka_message_t *msg = consumer_poll_message(kc, 1000);
        if (!msg)
        {
            continue;
        }

        if (!msg->err)
        {
            packet_metadata metadata;

            int parse_res = parse_packet((const unsigned char *)msg->payload, msg->len, &metadata);
            if (parse_res == 0)
            {
                int pub_res = publisher_send_metadata(pub, &metadata);
                if (pub_res == 0)
                {
                    printf("PROCESAT si TRIMIS: %s:%u -> %s:%u\t\t Protocol: %u\n",
                        metadata.src_ip, metadata.src_port,
                        metadata.dst_ip, metadata.dst_port,
                        metadata.protocol
                    );
                }
            }
        }
        rd_kafka_message_destroy(msg);
    }
    consumer_destroy(kc);
    publisher_destroy(pub);

    return 0;
}