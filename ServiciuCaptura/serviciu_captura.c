#include <stdio.h>
#include <stdlib.h>
#include <signal.h>
#include <string.h>
#include <pcap.h>
#include <librdkafka/rdkafka.h>
#include <pthread.h>

#include "packet_handler.h"

static pcap_t *g_pack = NULL;
static volatile sig_atomic_t g_running = 1;
volatile sig_atomic_t g_paused = 1;

static void sig_handler(int sig)
{
    (void)sig;
    g_running = 0;
    if (g_pack != NULL)
    {
        pcap_breakloop(g_pack);
    }
}

static int json_get_str(const char *json, const char *key, char *out, size_t max_len)
{
    char search[64];
    snprintf(search, sizeof(search), "\"%s\"", key);
    const char *p = strstr(json, search);
    if (!p)
    {
        return 0;
    }
    p = strchr(p + strlen(search), '"');
    if (!p)
    {
        return 0;
    }
    p++;
    const char *end = strchr(p, '"');
    if (!end)
    {
        return 0;
    }
    size_t len = (size_t)(end - p);
    if (len >= max_len)
    {
        len = max_len - 1;
    }
    memcpy(out, p, len);
    out[len] = '\0';
    return 1;
}

static void *control_listener(void *arg)
{
    (void)arg;
    const char *brokers = getenv("KAFKA_BOOTSTRAP_SERVERS");
    if (!brokers)
    {
        brokers = "localhost:9092";
    }

    char errstr[512];
    rd_kafka_conf_t *conf = rd_kafka_conf_new();
    rd_kafka_conf_set(conf, "bootstrap.servers", brokers, errstr, sizeof(errstr));
    rd_kafka_conf_set(conf, "group.id", "grup-control-captura", errstr, sizeof(errstr));
    rd_kafka_conf_set(conf, "auto.offset.reset", "latest", errstr, sizeof(errstr));

    rd_kafka_t *rk = rd_kafka_new(RD_KAFKA_CONSUMER, conf, errstr, sizeof(errstr));
    if (!rk) return NULL;

    rd_kafka_poll_set_consumer(rk);
    rd_kafka_topic_partition_list_t *topics = rd_kafka_topic_partition_list_new(1);
    rd_kafka_topic_partition_list_add(topics, "control-captura", RD_KAFKA_PARTITION_UA);
    rd_kafka_subscribe(rk, topics);
    rd_kafka_topic_partition_list_destroy(topics);

    while (g_running)
    {
        rd_kafka_message_t *msg = rd_kafka_consumer_poll(rk, 500);
        if (!msg) continue;

        if (msg->err == RD_KAFKA_RESP_ERR_NO_ERROR && msg->payload)
        {
            char buf[512];
            size_t len = msg->len < sizeof(buf) - 1 ? msg->len : sizeof(buf) - 1;
            memcpy(buf, msg->payload, len);
            buf[len] = '\0';

            char action[32] = "", bpf[256] = "";
            json_get_str(buf, "action", action, sizeof(action));
            json_get_str(buf, "bpf_filter", bpf, sizeof(bpf));

            if (strcmp(action, "PAUSE") == 0)
            {
                g_paused = 1;
                printf("\n[CONTROL] Captura pusa pe PAUZA.\n");
            }
            else if (strcmp(action, "RESUME") == 0)
            {
                g_paused = 0;
                printf("\n[CONTROL] Captura RELUATA.\n");
            }
            else if (strcmp(action, "START") == 0)
            {
                g_paused = 0;
                if (g_pack && strlen(bpf) > 0)
                {
                    struct bpf_program fp;
                    if (pcap_compile(g_pack, &fp, bpf, 1, PCAP_NETMASK_UNKNOWN) == 0)
                    {
                        pcap_setfilter(g_pack, &fp);
                        pcap_freecode(&fp);
                        printf("\n[CONTROL] Filtru BPF actualizat: '%s'\n", bpf);
                    }
                }
                printf("[CONTROL] Captura ACTIVA.\n");
            }
            else if (strcmp(action, "STOP") == 0)
            {
                printf("\n[CONTROL] Comanda STOP primita.\n");
                g_running = 0;
                if (g_pack != NULL) pcap_breakloop(g_pack);
            }
            else if (strcmp(action, "STATUS") == 0)
            {
                struct pcap_stat st;
                printf("\n[STATUS] Stare: %s", g_paused ? "PAUSED" : "RUNNING");
                if (g_pack && pcap_stats(g_pack, &st) == 0)
                    printf(" | Pachete receptionate: %u | Pierdute: %u", st.ps_recv, st.ps_drop);
                printf("\n");
            }
            fflush(stdout);
        }
        rd_kafka_message_destroy(msg);
    }

    rd_kafka_consumer_close(rk);
    rd_kafka_destroy(rk);
    return NULL;
}

int main(void)
{
    signal(SIGINT, sig_handler);
    signal(SIGTERM, sig_handler);

    pcap_if_t *alldevs = NULL;
    pcap_if_t *dev;
    char errbuf[PCAP_ERRBUF_SIZE];
    char target[256];

    const char *brokers = getenv("KAFKA_BOOTSTRAP_SERVERS");
    if (!brokers)
    {
        brokers = "localhost:9092";
    }

    rd_kafka_conf_t *conf = rd_kafka_conf_new();
    char errstr[512];

    if (rd_kafka_conf_set(conf, "bootstrap.servers", brokers, errstr, sizeof(errstr)) != RD_KAFKA_CONF_OK)
    {
        fprintf(stderr, "Eroare la configurarea Kafka: %s!\n", errstr);
        rd_kafka_conf_destroy(conf);
        return 1;
    }

    rd_kafka_conf_set(conf, "queue.buffering.max.messages", "500000", NULL, 0);
    rd_kafka_conf_set(conf, "queue.buffering.max.kbytes", "1048576", NULL, 0);
    rd_kafka_conf_set(conf, "linger.ms", "10", NULL, 0);
    rd_kafka_conf_set(conf, "batch.num.messages", "5000", NULL, 0);
    rd_kafka_conf_set(conf, "compression.codec", "lz4", NULL, 0);
    rd_kafka_conf_set(conf, "acks", "1", NULL, 0);

    rd_kafka_t *producer = rd_kafka_new(RD_KAFKA_PRODUCER, conf, errstr, sizeof(errstr));
    if (!producer)
    {
        fprintf(stderr, "Eroare la crearea producatorului Kafka: %s!\n", errstr);
        return 1;
    }

    if (pcap_findalldevs(&alldevs, errbuf) == -1)
    {
        fprintf(stderr, "Eroare la enumerarea interfetelor: %s!\n", errbuf);
        rd_kafka_destroy(producer);
        return 1;
    }
        
    if (alldevs == NULL)
    {
        fprintf(stderr, "Nu exista interfete disponibile!\n");
        rd_kafka_destroy(producer);
        return 1;
    }

    printf("Interfetele disponibile:\n");
    int i = 1;
    for (dev = alldevs; dev != NULL; dev = dev->next) {
        printf("%d. %s", i++, dev->name);
        if (dev->description != NULL)
        {
            printf(" - %s", dev->description);
        }
        printf("\n");
    }

    const char *env_iface = getenv("CAPTURE_INTERFACE");
    if (env_iface != NULL && env_iface[0] != '\0')
    {
        snprintf(target, sizeof(target), "%s", env_iface);
    }
    else
    {
        printf("\nIntroduceti numele interfetei dorite: ");
        if (scanf("%255s", target) != 1)
        {
            fprintf(stderr, "Eroare la citire!\n");
            pcap_freealldevs(alldevs);
            rd_kafka_destroy(producer);
            return 1;
        }
    }

    pcap_if_t *selected = NULL;
    for (dev = alldevs; dev != NULL; dev = dev->next)
    {
        if (strcmp(dev->name, target) == 0)
        {
            selected = dev;
            break;
        }
    }
    if (selected == NULL)
    {
        printf("Interfata selectata nu a fost gasita!\n");
        pcap_freealldevs(alldevs);
        rd_kafka_destroy(producer);
        return 1;
    }
    printf("\nAti selectat interfata: %s.\n", selected->name);
    
    g_pack = pcap_open_live(selected->name, 65535, 1, 1000, errbuf);
    if (g_pack == NULL)
    {
        fprintf(stderr, "Eroare la deschiderea interfetei %s: %s!\n", selected->name, errbuf);
        pcap_freealldevs(alldevs);
        rd_kafka_destroy(producer);
        return 1;
    }
    pcap_freealldevs(alldevs);

    struct bpf_program fp;
    char filter_exp[] = "not (tcp port 9092 or tcp port 29092)";
    if (pcap_compile(g_pack, &fp, filter_exp, 1, PCAP_NETMASK_UNKNOWN) == -1)
    {
        fprintf(stderr, "Avertisment: Nu s-a putut compila filtrul BPF (%s): %s\n", filter_exp, pcap_geterr(g_pack));
    }
    else
    {
        if (pcap_setfilter(g_pack, &fp) == -1)
        {
            fprintf(stderr, "Avertisment: Nu s-a putut aplica filtrul BPF: %s\n", pcap_geterr(g_pack));
        }
        else
        {
            printf("Filtru BPF activat: '%s' (previne bucla de trafic Kafka).\n", filter_exp);
        }
        pcap_freecode(&fp);
    }

    pthread_t ctrl_thread;
    pthread_create(&ctrl_thread, NULL, control_listener, NULL);

    pcap_loop(g_pack, 0, packet_handler, (u_char *)producer);

    g_running = 0;
    pthread_join(ctrl_thread, NULL);

    pcap_close(g_pack);
    g_pack = NULL;
    rd_kafka_flush(producer, 5000);
    rd_kafka_destroy(producer);
    printf("ServiciuCaptura oprit cu succes.\n");

    return 0;
}
