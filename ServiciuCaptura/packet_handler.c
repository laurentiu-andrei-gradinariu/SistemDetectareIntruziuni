#include <stdio.h>
#include <time.h>
#include <librdkafka/rdkafka.h>

#include "packet_handler.h"

#define KAFKA_TOPIC "raw-packets"


void packet_handler(u_char *user_data, const struct pcap_pkthdr *header, const u_char *packet)
{
    if (g_paused)
    {
        return;
    }

    rd_kafka_t *producer = (rd_kafka_t *) user_data;
    if (producer == NULL || header == NULL || packet == NULL)
    {
        return;
    }

    rd_kafka_resp_err_t err = rd_kafka_producev(producer, 
        RD_KAFKA_V_TOPIC(KAFKA_TOPIC), 
        RD_KAFKA_V_VALUE((void *)packet, header->caplen), 
        RD_KAFKA_V_MSGFLAGS(RD_KAFKA_MSG_F_COPY),
        RD_KAFKA_V_END
    );

    if (err == RD_KAFKA_RESP_ERR__QUEUE_FULL)
    {
        rd_kafka_poll(producer, 10);
        err = rd_kafka_producev(producer, 
            RD_KAFKA_V_TOPIC(KAFKA_TOPIC), 
            RD_KAFKA_V_VALUE((void *)packet, header->caplen), 
            RD_KAFKA_V_MSGFLAGS(RD_KAFKA_MSG_F_COPY),
            RD_KAFKA_V_END
        );
    }

    fflush(stdout);
}
