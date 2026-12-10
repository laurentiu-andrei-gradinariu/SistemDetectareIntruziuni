#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "consumer.h"
#include "deserialize.h"
#include "tcp_fsm.h"
#include "connection_table.h"
#include "publisher.h"

int main(void)
{
    const char *brokers = getenv("KAFKA_BOOTSTRAP_SERVERS");
    if (!brokers)
    {
        brokers = "localhost:9092";
    }

    kafka_consumer_t *kc = consumer_init(brokers, "grup-c-fsm", "packet-metadata");
    hash_table *ht = init();
    state_publisher *pub = publisher_init(brokers, "stare-conexiune");

    if (!kc || !ht || !pub)
    {
        fprintf(stderr, "Eroare la initializarea serviciului!\n");
        return 1;
    }

    printf("Serviciul FSM in C cu Tabela Hash a pornit...\n");

    while (1)
    {
        rd_kafka_message_t *msg = consumer_poll_message(kc, 1000);
        if (!msg)
        {
            continue;
        }

        if (msg->err == RD_KAFKA_RESP_ERR_NO_ERROR)
        {
            char json_buf[512];
            size_t copy_len = msg->len < sizeof(json_buf) - 1 ? msg->len : sizeof(json_buf) - 1;
            memcpy(json_buf, msg->payload, copy_len);
            json_buf[copy_len] = '\0';

            packet_metadata_t pkt;
            if (deserialize_json_packet(json_buf, &pkt) && pkt.protocol == 6)
            {
                connection_key key = create_key(pkt.ip_src, pkt.port_src, pkt.ip_dst, pkt.port_dst);
                tcp_state current_st = get(ht, &key);
                event ev = determine_event(pkt.tcp_flags);

                if (ev != UNKNOWN)
                {
                    tcp_state new_st = next_state(current_st, ev);

                    if (new_st != current_st)
                    {
                        printf("[%s:%u <-> %s:%u] Stare schimbata: %s -> %s (Eveniment: %s)\n",
                               pkt.ip_src, pkt.port_src, pkt.ip_dst, pkt.port_dst,
                               state_to_str(current_st), state_to_str(new_st), event_to_str(ev));

                        publisher_send_state(pub, pkt.ip_src, pkt.port_src, pkt.ip_dst, pkt.port_dst,
                                             state_to_str(current_st), state_to_str(new_st), event_to_str(ev));

                        if (new_st == CLOSED)
                        {
                            remove_connection(ht, &key);
                        }
                        else
                        {
                            put(ht, &key, new_st);
                        }
                    }
                }
            }
        }

        rd_kafka_message_destroy(msg);
    }

    publisher_destroy(pub);
    destroy_hash_table(ht);
    consumer_destroy(kc);
    return 0;
}