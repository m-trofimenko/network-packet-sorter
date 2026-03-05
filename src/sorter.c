#include <stdio.h>
#include <stdlib.h>
#include <string.h>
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
#include <pthread.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <net/ethernet.h>
#include <pcap/pcap.h>
#include <unistd.h>
#include <ctype.h>
#include <dirent.h>
#include <sys/stat.h>
#include <errno.h>
#include <strings.h>

#include "sorter_defs.h"

/* Global state and simple queue/session helpers */
static pkt_queue_t q_ftp, q_ftp_data, q_tcp_clean, q_other;
static int cnt_ftp = 0, cnt_ftp_data = 0, cnt_tcp_clean = 0, cnt_other = 0;
static int verbose = 0;

static session_state_t *sessions = NULL;
static size_t sessions_count = 0;

static data_session_t data_sessions[MAX_DATA_SESS];
static size_t data_sessions_count = 0;

static void queue_init(pkt_queue_t *q, pcap_dumper_t *dumper) {
    pthread_mutex_init(&q->mtx, NULL);
    pthread_cond_init(&q->cv, NULL);
    q->head = q->tail = NULL;
    q->closed = 0;
    q->dumper = dumper;
}

static void queue_push(pkt_queue_t *q, const struct pcap_pkthdr *hdr, const u_char *data) {
    packet_node_t *n = malloc(sizeof(*n));
    if (!n) return;
    n->hdr = *hdr;
    n->data = malloc(hdr->caplen);
    if (n->data && hdr->caplen) memcpy(n->data, data, hdr->caplen);
    n->next = NULL;
    pthread_mutex_lock(&q->mtx);
    if (q->tail) q->tail->next = n; else q->head = n;
    q->tail = n;
    pthread_cond_signal(&q->cv);
    pthread_mutex_unlock(&q->mtx);
}

static packet_node_t *queue_pop(pkt_queue_t *q) {
    pthread_mutex_lock(&q->mtx);
    while (!q->head && !q->closed) pthread_cond_wait(&q->cv, &q->mtx);
    packet_node_t *n = q->head;
    if (n) {
        q->head = n->next;
        if (!q->head) q->tail = NULL;
    }
    pthread_mutex_unlock(&q->mtx);
    return n;
}

static void queue_close(pkt_queue_t *q) {
    pthread_mutex_lock(&q->mtx);
    q->closed = 1;
    pthread_cond_broadcast(&q->cv);
    pthread_mutex_unlock(&q->mtx);
}

static void *handler_thread(void *arg) {
    pkt_queue_t *q = (pkt_queue_t*)arg;
    for (;;) {
        packet_node_t *n = queue_pop(q);
        if (!n) {
            /* if closed and empty, exit */
            pthread_mutex_lock(&q->mtx);
            int closed = q->closed && q->head==NULL;
            pthread_mutex_unlock(&q->mtx);
            if (closed) break;
            continue;
        }
        if (q->dumper) pcap_dump((u_char*)q->dumper, &n->hdr, n->data);
        if (n->data) free(n->data);
        free(n);
    }
    if (q->dumper) pcap_dump_close(q->dumper);
    return NULL;
}

static void normalize_key(session_key_t *k) {
    if (k->ip1 > k->ip2 || (k->ip1==k->ip2 && k->port1 > k->port2)) {
        uint32_t t_ip = k->ip1; k->ip1 = k->ip2; k->ip2 = t_ip;
        uint16_t t_p = k->port1; k->port1 = k->port2; k->port2 = t_p;
    }
}

static session_state_t *find_or_add_session(const session_key_t *k, uint32_t orig_src_ip, uint16_t orig_src_port) {
    for (size_t i=0;i<sessions_count;i++) {
        if (sessions[i].key.ip1==k->ip1 && sessions[i].key.ip2==k->ip2 &&
            sessions[i].key.port1==k->port1 && sessions[i].key.port2==k->port2) return &sessions[i];
    }
    if (sessions_count >= MAX_SESSIONS) return NULL;
    session_state_t *s = &sessions[sessions_count++];
    memset(s, 0, sizeof(*s));
    s->key = *k;
    s->initiator_ip = orig_src_ip;
    s->initiator_port = orig_src_port;
    return s;
}

static inline uint16_t read_u16(const u_char *p) { return (p[0]<<8)|p[1]; }

static int process_pcap_file(const char *infile) {
    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_t *p = pcap_open_offline(infile, errbuf);
    if (!p) { fprintf(stderr, "pcap_open_offline(%s): %s\n", infile, errbuf); return 1; }

    struct pcap_pkthdr *hdr;
    const u_char *data;
    int res;

    while ((res = pcap_next_ex(p, &hdr, &data)) >= 0) {
        if (res==0) continue;
        if (hdr->caplen < sizeof(struct ether_header)) continue;
        const struct ether_header *eth = (const struct ether_header*)data;
        if (ntohs(eth->ether_type) != ETHERTYPE_IP) continue;
        const u_char *ip_pkt = data + sizeof(struct ether_header);
        if (hdr->caplen < sizeof(struct ether_header) + 20) continue;
        uint8_t ver_ihl = ip_pkt[0];
        uint8_t version = ver_ihl >> 4;
        if (version != 4) continue;
        int ip_hdr_len = (ver_ihl & 0x0f) * 4;
        if (hdr->caplen < sizeof(struct ether_header) + ip_hdr_len + 20) continue;
        uint8_t protocol = ip_pkt[9];
        /* Handle non-TCP (UDP/ICMP/others) immediately. Map TFTP (UDP/69) to ftp_data */
        if (protocol != IPPROTO_TCP) {
            if (protocol == IPPROTO_UDP) {
                /* UDP header: 4 bytes of ports + len+cksum */
                if (hdr->caplen >= (size_t)(sizeof(struct ether_header) + ip_hdr_len + 8)) {
                    const u_char *udp_hdr = ip_pkt + ip_hdr_len;
                    uint16_t udp_sport = (udp_hdr[0] << 8) | udp_hdr[1];
                    uint16_t udp_dport = (udp_hdr[2] << 8) | udp_hdr[3];
                    if (udp_sport == 69 || udp_dport == 69) {
                        queue_push(&q_ftp_data, hdr, data);
                        cnt_ftp_data++;
                        continue;
                    }
                }
            }
            queue_push(&q_other, hdr, data);
            cnt_other++;
            continue;
        }
        const u_char *tcp_pkt = ip_pkt + ip_hdr_len;
        uint32_t src_ip, dst_ip;
        memcpy(&src_ip, ip_pkt + 12, 4);
        memcpy(&dst_ip, ip_pkt + 16, 4);
        uint16_t src_port = (tcp_pkt[0] << 8) | tcp_pkt[1];
        uint16_t dst_port = (tcp_pkt[2] << 8) | tcp_pkt[3];
        uint8_t tcp_flags = tcp_pkt[13];
        int tcp_hdr_len = (tcp_pkt[12] >> 4) * 4;
        int payload_off = sizeof(struct ether_header) + ip_hdr_len + tcp_hdr_len;
        uint32_t payload_len = (hdr->caplen > (uint32_t)payload_off) ? (hdr->caplen - (uint32_t)payload_off) : 0;

        /* Parse FTP control channel payload for PORT/PASV to discover data sessions */
        if ((src_port==21 || dst_port==21) && payload_len > 0) {
            const u_char *payload = tcp_pkt + tcp_hdr_len;
            /* normalize to a C string for simple parsing (not null-terminated, so copy) */
            int m = payload_len < 1023 ? (int)payload_len : 1023;
            char buf[1024];
            char lower[1024];
            memcpy(buf, payload, m);
            buf[m] = '\0';
            for (int ki=0; ki<m; ki++) lower[ki] = tolower((unsigned char)buf[ki]);
            lower[m] = '\0';
            /* client->server commands are sent to dst_port==21 */
            if (dst_port == 21) {
                char *p = strstr(lower, "port ");
                if (p) {
                    p += 5; /* skip PORT */
                    /* map p back to original buffer */
                    int ofs = p - lower;
                    char *orig = buf + ofs;
                    int h1,h2,h3,h4,p1,p2;
                    if (sscanf(orig, "%d,%d,%d,%d,%d,%d", &h1,&h2,&h3,&h4,&p1,&p2) == 6) {
                        if (data_sessions_count < MAX_DATA_SESS) {
                            data_session_t *ds = &data_sessions[data_sessions_count++];
                            ds->client_ip = (h4<<24) | (h3<<16) | (h2<<8) | (h1);
                            ds->server_ip = dst_ip; /* server is dst */
                            ds->client_port = p1*256 + p2;
                            ds->server_port = 20; /* server will use port 20 as source */
                        }
                    }
                }
            }
            /* server->client replies (src_port==21) may contain PASV (227) */
            if (src_port == 21) {
                char *p = strchr(buf, '(');
                if (p) {
                    int h1,h2,h3,h4,p1,p2;
                    if (sscanf(p, "(%d,%d,%d,%d,%d,%d", &h1,&h2,&h3,&h4,&p1,&p2) == 6) {
                        if (data_sessions_count < MAX_DATA_SESS) {
                            data_session_t *ds = &data_sessions[data_sessions_count++];
                            ds->server_ip = src_ip; /* use parsed src_ip for consistent byte-order */
                            ds->client_ip = dst_ip; /* client is dst */
                            ds->server_port = p1*256 + p2;
                            ds->client_port = 0; /* unknown */
                        }
                    }
                } else {
                    /* try EPSV: look for a number inside parentheses or bars */
                    char *q = strstr(lower, "epsv");
                    if (q) {
                        /* find digits sequence */
                        char *d = q;
                        while (*d && !isdigit((unsigned char)*d)) d++;
                        if (*d) {
                            int port = atoi(d);
                            if (port>0 && data_sessions_count < MAX_DATA_SESS) {
                                data_session_t *ds = &data_sessions[data_sessions_count++];
                                ds->server_ip = src_ip;
                                ds->client_ip = dst_ip;
                                ds->server_port = port;
                                ds->client_port = 0;
                            }
                        }
                    }
                }
            }
        }

        session_key_t key;
        key.ip1 = src_ip;
        key.ip2 = dst_ip;
        key.port1 = src_port;
        key.port2 = dst_port;
        normalize_key(&key);
        session_state_t *st = find_or_add_session(&key, src_ip, src_port);
        if (!st) continue;
        /* initialize buffer pointers if new */
        if (!st->buf_head && !st->buf_tail) { st->buf_head = st->buf_tail = NULL; st->buf_count = 0; }

        int syn = tcp_flags & 0x02;
        int ack = tcp_flags & 0x10;
        int fin = tcp_flags & 0x01;
        /* Determine direction relative to the original initiator (the side that sent first SYN) */
        int from_a = (src_ip == st->initiator_ip && src_port == st->initiator_port);

        if (syn && !ack) {
            if (from_a) st->handshake_syn = 1;
        } else if (syn && ack) {
            if (!from_a) st->handshake_synack = 1;
        } else if (ack && !syn && !fin) {
            if (st->handshake_syn && st->handshake_synack) st->handshake_ack = 1;
        }

        if (fin) {
            if (from_a) st->fin_from_a = 1; else st->fin_from_b = 1;
        }

        /* Classification and buffering:
           - FTP control/data packets can be written immediately
           - other TCP packets are buffered per-session until session closure determines
             whether they are "clean" (closed properly) or not. */
        int handled_now = 0;
        if (protocol == IPPROTO_TCP) {
            /* ftp control */
            if (src_port==21 || dst_port==21) {
                queue_push(&q_ftp, hdr, data);
                cnt_ftp++;
                handled_now = 1;
            }
            /* ftp data by port 20 or discovered passive/data sessions */
            else {
                int is_ftp_data = 0;
                if (src_port==20 || dst_port==20) is_ftp_data = 1;
                else {
                    for (size_t di=0; di<data_sessions_count; di++) {
                        data_session_t *ds = &data_sessions[di];
                        if (ds->server_port == 0) continue;
                        if ((dst_ip == ds->server_ip && dst_port == ds->server_port && (ds->client_ip==0 || src_ip==ds->client_ip)) ||
                            (src_ip == ds->server_ip && src_port == ds->server_port && (ds->client_ip==0 || dst_ip==ds->client_ip))) {
                            is_ftp_data = 1; break;
                        }
                    }
                }
                if (is_ftp_data) {
                    queue_push(&q_ftp_data, hdr, data);
                    cnt_ftp_data++;
                    handled_now = 1;
                }
            }
        }

        if (!handled_now) {
            if (protocol == IPPROTO_TCP) {
                /* buffer into session until closure */
                packet_node_t *bn = malloc(sizeof(*bn));
                bn->hdr = *hdr;
                bn->data = malloc(hdr->caplen);
                memcpy(bn->data, data, hdr->caplen);
                bn->next = NULL;
                if (st->buf_tail) st->buf_tail->next = bn; else st->buf_head = bn;
                st->buf_tail = bn;
                st->buf_count++;
            } else {
                /* non-TCP: immediate other */
                queue_push(&q_other, hdr, data);
                cnt_other++;
            }
        }

        /* If session just became clean (both FINs seen and handshake), flush buffer to tcp_clean */
        if (!st->is_clean && st->handshake_syn && st->handshake_synack && st->handshake_ack && st->fin_from_a && st->fin_from_b) {
            st->is_clean = 1;
            /* flush buffered packets to tcp_clean */
            packet_node_t *bn = st->buf_head;
            while (bn) {
                queue_push(&q_tcp_clean, &bn->hdr, bn->data);
                cnt_tcp_clean++;
                packet_node_t *next = bn->next;
                free(bn->data);
                free(bn);
                bn = next;
            }
            st->buf_head = st->buf_tail = NULL;
            st->buf_count = 0;
        }
    }
    pcap_close(p);
    return 0;
}

static int ends_with_pcap(const char *name) {
    size_t l = strlen(name);
    if (l < 5) return 0;
    const char *ext = name + l - 5;
    if (strcasecmp(ext, ".pcap") == 0) return 1;
    if (l >= 6) {
        const char *ext2 = name + l - 6;
        if (strcasecmp(ext2, ".pcapng") == 0) return 1;
    }
    return 0;
}

int main(int argc, char **argv) {
    const char *inpath = NULL;
    if (argc == 2) {
        inpath = argv[1];
    } else if (argc == 3) {
        if (strcmp(argv[1], "-v") == 0 || strcmp(argv[1], "--verbose") == 0) {
            verbose = 1;
            inpath = argv[2];
        }
    }
    if (!inpath) {
        fprintf(stderr, "Usage: %s [-v|--verbose] <input.pcap|dir-with-pcaps>\n", argv[0]);
        return 2;
    }

    sessions = calloc(MAX_SESSIONS, sizeof(session_state_t));
    if (!sessions) { perror("calloc"); return 1; }

    /* Prepare dumpers and handler threads before processing */
    pcap_t *dead = pcap_open_dead(DLT_EN10MB, SNAPLEN);
    if (!dead) { fprintf(stderr, "pcap_open_dead failed\n"); return 1; }
    pcap_dumper_t *d_ftp = pcap_dump_open(dead, "ftp.pcap");
    pcap_dumper_t *d_ftp_data = pcap_dump_open(dead, "ftp_data.pcap");
    pcap_dumper_t *d_tcp_clean = pcap_dump_open(dead, "tcp_clean.pcap");
    pcap_dumper_t *d_other = pcap_dump_open(dead, "other.pcap");
    if (!d_ftp || !d_ftp_data || !d_tcp_clean || !d_other) { fprintf(stderr, "pcap_dump_open failed\n"); return 1; }

    queue_init(&q_ftp, d_ftp);
    queue_init(&q_ftp_data, d_ftp_data);
    queue_init(&q_tcp_clean, d_tcp_clean);
    queue_init(&q_other, d_other);

    pthread_t t_ftp, t_ftp_data, t_tcp_clean, t_other;
    pthread_create(&t_ftp, NULL, handler_thread, &q_ftp);
    pthread_create(&t_ftp_data, NULL, handler_thread, &q_ftp_data);
    pthread_create(&t_tcp_clean, NULL, handler_thread, &q_tcp_clean);
    pthread_create(&t_other, NULL, handler_thread, &q_other);

    struct stat st;
    if (stat(inpath, &st) == 0 && S_ISDIR(st.st_mode)) {
        DIR *d = opendir(inpath);
        if (!d) { fprintf(stderr, "opendir(%s): %s\n", inpath, strerror(errno)); return 1; }
        char **files = NULL;
        size_t files_cap = 0, files_len = 0;
        struct dirent *de;
        while ((de = readdir(d)) != NULL) {
            if (!ends_with_pcap(de->d_name)) continue;
            if (files_len+1 > files_cap) { files_cap = files_cap ? files_cap*2 : 16; files = realloc(files, files_cap * sizeof(char*)); }
            size_t need = strlen(inpath) + 1 + strlen(de->d_name) + 1;
            char *path = malloc(need);
            snprintf(path, need, "%s/%s", inpath, de->d_name);
            files[files_len++] = path;
        }
        closedir(d);
        if (files_len == 0) { fprintf(stderr, "no .pcap files found in %s\n", inpath); }
        else {
            qsort(files, files_len, sizeof(char*), (int(*)(const void*,const void*))strcmp);
            for (size_t i=0;i<files_len;i++) {
                process_pcap_file(files[i]);
                free(files[i]);
            }
            free(files);
        }
    } else {
        process_pcap_file(inpath);
    }

    /* After processing all files, flush remaining buffered session packets to other */
    for (size_t i=0;i<sessions_count;i++) {
        session_state_t *s2 = &sessions[i];
        if (s2->buf_head) {
            packet_node_t *bn = s2->buf_head;
            while (bn) {
                queue_push(&q_other, &bn->hdr, bn->data);
                cnt_other++;
                packet_node_t *next = bn->next;
                free(bn->data);
                free(bn);
                bn = next;
            }
            s2->buf_head = s2->buf_tail = NULL;
            s2->buf_count = 0;
        }
    }

    if (verbose) {
        fprintf(stderr, "discovered %zu data sessions, %zu tcp sessions\n", data_sessions_count, sessions_count);
    }

    /* close queues */
    queue_close(&q_ftp);
    queue_close(&q_ftp_data);
    queue_close(&q_tcp_clean);
    queue_close(&q_other);

    /* join threads */
    pthread_join(t_ftp, NULL);
    pthread_join(t_ftp_data, NULL);
    pthread_join(t_tcp_clean, NULL);
    pthread_join(t_other, NULL);

    pcap_close(dead);
    if (verbose) {
        fprintf(stderr, "final counts: ftp=%d ftp_data=%d tcp_clean=%d other=%d\n",
                cnt_ftp, cnt_ftp_data, cnt_tcp_clean, cnt_other);
    }
    free(sessions);
    return 0;
}
