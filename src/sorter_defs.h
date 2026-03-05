#ifndef SORTER_DEFS_H
#define SORTER_DEFS_H

#include <stdint.h>
#include <sys/types.h>
#ifndef u_int
typedef unsigned int u_int;
#endif
#ifndef u_short
typedef unsigned short u_short;
#endif
#ifndef u_char
typedef unsigned char u_char;
#endif

#include <pcap/pcap.h>
#include <pthread.h>

#define MAX_SESSIONS 65536
#define SNAPLEN 65535
#define MAX_DATA_SESS 1024

typedef struct packet_node {
    struct pcap_pkthdr hdr;
    u_char *data;
    struct packet_node *next;
} packet_node_t;

typedef struct pkt_queue {
    pthread_mutex_t mtx;
    pthread_cond_t cv;
    packet_node_t *head, *tail;
    int closed;
    pcap_dumper_t *dumper;
} pkt_queue_t;

typedef struct session_key {
    uint32_t ip1, ip2;
    uint16_t port1, port2;
} session_key_t;

typedef struct session_state {
    session_key_t key;
    int handshake_syn;
    int handshake_synack;
    int handshake_ack;
    int fin_from_a;
    int fin_from_b;
    int is_clean;
    /* which endpoint initiated the session (original SYN sender) */
    uint32_t initiator_ip;
    uint16_t initiator_port;
    /* buffer packets seen for this session until we can classify as clean/other */
    packet_node_t *buf_head;
    packet_node_t *buf_tail;
    size_t buf_count;
} session_state_t;

typedef struct data_session {
    uint32_t server_ip;
    uint32_t client_ip;
    uint16_t server_port; /* usually 20 or passive port */
    uint16_t client_port;
} data_session_t;

#endif /* SORTER_DEFS_H */
