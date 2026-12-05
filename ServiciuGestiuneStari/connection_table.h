#ifndef __CONNECTION_TABLE_H
#define __CONNECTION_TABLE_H

#include <stdint.h>
#include <stddef.h>

#include "tcp_fsm.h"

#define SIZE 65536

typedef struct {
    uint32_t ip_min;
    uint32_t ip_max;
    uint16_t port_min;
    uint16_t port_max;
} connection_key;

typedef struct node {
    connection_key key;
    tcp_state state;
    struct node *next; 
} node;

typedef struct {
    node *groups[SIZE];
    size_t total;
} hash_table;

hash_table *init(void);
void destroy_hash_table(hash_table *table);
connection_key create_key(const char *ip_src_str, uint16_t port_src, const char *ip_dst_str, uint16_t port_dst);
tcp_state get(hash_table *table, const connection_key *key);
void put(hash_table *table, const connection_key *key, tcp_state new_state);
void remove_connection(hash_table *table, const connection_key *key);

#endif