#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <arpa/inet.h>

#include "connection_table.h"

static uint32_t hash_func(const connection_key *k)
{
    uint32_t hash = 2166136261u;

    hash = (hash ^ k->ip_min) * 16777619u;
    hash = (hash ^ k->ip_max) * 16777619u;
    hash = (hash ^ k->port_min) * 16777619u;
    hash = (hash ^ k->port_max) * 16777619u;

    return hash % SIZE;
}

static int compare_key(const connection_key *k1, const connection_key *k2)
{
    if (k1->ip_min == k2->ip_min && 
        k1->ip_max == k2->ip_max && 
        k1->port_min == k2->port_min && 
        k1->port_max == k2->port_max)
    {
        return 1;
    }
    return 0;
}

connection_key create_key(const char *ip_src_str, uint16_t port_src, const char *ip_dst_str, uint16_t port_dst)
{
    connection_key k;
    uint32_t ip1 = inet_addr(ip_src_str);
    uint32_t ip2 = inet_addr(ip_dst_str);

    if (ip1 < ip2 || (ip1 == ip2 && port_src < port_dst))
    {
        k.ip_min = ip1;
        k.ip_max = ip2;
        k.port_min = port_src;
        k.port_max = port_dst;
    }
    else
    {
        k.ip_min = ip2;
        k.ip_max = ip1;
        k.port_min = port_dst;
        k.port_max = port_src;
    }

    return k;
}

hash_table *init(void)
{
    hash_table *table = malloc(sizeof(hash_table));
    if (!table)
    {
        return NULL;
    }
    for (int i = 0; i < SIZE; i++)
    {
        table->groups[i] = NULL;
    }
    table->total = 0;

    return table;
}

tcp_state get(hash_table *table, const connection_key *key)
{
    if (!table || !key)
    {
        return CLOSED;
    }

    uint32_t idx = hash_func(key);
    node *curr = table->groups[idx];

    while (curr != NULL)
    {
        if (compare_key(&(curr->key), key))
        {
            return curr->state;
        }
        curr = curr->next;
    }

    return CLOSED;
}

void put(hash_table *table, const connection_key *key, tcp_state new_state)
{
    if (!table || !key)
    {
        return;
    }

    uint32_t idx = hash_func(key);
    node *curr = table->groups[idx];

    while (curr != NULL)
    {
        if (compare_key(&(curr->key), key))
        {
            curr->state = new_state;
            return;
        }
        curr = curr->next;
    }

    node *new_node = malloc(sizeof(node));
    if (!new_node)
    {
        return;
    }

    new_node->key = *key;
    new_node->state = new_state;
    new_node->next = table->groups[idx];
    table->groups[idx] = new_node;
    table->total++;
}

void remove_connection(hash_table *table, const connection_key *key)
{
    if (!table || !key)
    {
        return;
    }

    uint32_t idx = hash_func(key);
    node *curr = table->groups[idx];
    node *prev = NULL;

    while (curr != NULL)
    {
        if (compare_key(&(curr->key), key))
        {
            if (prev == NULL)
            {
                table-> groups[idx] = curr->next;
            }
            else
            {
                prev->next = curr->next;
            }

            free(curr);
            table->total--;
            return;
        }
        prev = curr;
        curr = curr -> next;
    }
}

void destroy_hash_table(hash_table *table)
{
    if (!table)
    {
        return;
    }
    for (int i = 0; i < SIZE; i++)
    {
        node *curr = table->groups[i];
        while (curr != NULL)
        {
            node *tmp = curr;
            curr = curr->next;
            free(tmp);
        }
    }

    free(table);
}