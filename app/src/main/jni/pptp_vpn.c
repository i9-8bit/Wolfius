// WARNING FOR FUTURE VIEWERS!
// This file is completely vibecoded, but it seems to work :3

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <fcntl.h>
#include <sys/select.h>
#include <errno.h>
#include <sys/ioctl.h>
#include <net/if.h>
#include <sys/time.h>
#include <time.h>
#include <sys/uio.h>
#include <netdb.h>

#include <android/log.h>

#include "lwip/init.h"
#include "lwip/netif.h"
#include "lwip/pbuf.h"
#include "lwip/tcp.h"
#include "lwip/udp.h"
#include "lwip/timeouts.h"
#include "lwip/ip_addr.h"

#define LOG_TAG "Wolfius_PPTP"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, LOG_TAG, __VA_ARGS__)
#define LOGD(...) __android_log_print(ANDROID_LOG_DEBUG, LOG_TAG, __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, LOG_TAG, __VA_ARGS__)
#define LOGW(...) __android_log_print(ANDROID_LOG_WARN, LOG_TAG, __VA_ARGS__)

#define PPTP_PORT 1723
#define PROXY_PORT 7998
#define BYPASS_PROXY_PORT 7996
#define CLIENT_IP_STR "10.0.0.2"
#define SERVER_IP_STR "10.0.0.1"
#define UDP_RESOLVER_PORT 7999
#define MAX_CONNS 256
#define MAX_DNS_REQS 64
#define MAX_SESSIONS 256
#define MAX_TUNNELS 128

#ifndef SO_BINDTODEVICE
#define SO_BINDTODEVICE 25
#endif

__attribute__((used))
u32_t sys_now(void) {
    struct timeval tv;
    gettimeofday(&tv, NULL);
    return (u32_t)(tv.tv_sec * 1000LL + tv.tv_usec / 1000LL);
}

static int lcp_sent_req = 0;
static int lcp_got_ack = 0;
static int lcp_sent_ack = 0;

static int ipcp_sent_req = 0;
static int ipcp_got_ack = 0;
static int ipcp_sent_ack = 0;

static struct in_addr local_physical_addr;
static char physical_ifname[IFNAMSIZ] = "wlan0";

static int client_ctrl_fd = -1;
static struct sockaddr_in client_ctrl_sin;
static uint16_t active_call_id = 0;

static uint32_t highest_recv_gre_seq = 0;
static int has_recv_gre_seq = 0;

static int gre_fd = -1;
static int real_dns_fd = -1;
static int bypass_proxy_fd = -1;
static struct netif pptp_netif;
static uint32_t global_seq = 1;

#pragma pack(push, 1)
struct pptp_header {
    uint16_t length;
    uint16_t pptp_type;
    uint32_t magic;
    uint16_t ctrl_type;
    uint16_t reserved0;
};

struct proxy_session {
    uint32_t client_ip;
    uint16_t client_port;
    uint32_t server_ip;
    uint16_t server_port;
    uint32_t client_seq;
    uint32_t server_seq;
    int fd;
    int is_udp;
    int active;
    uint16_t local_loopback_port;
    int connecting;
    time_t last_activity;
    int client_closed;
    int server_closed;
};

struct pptp_start_rqst {
    struct pptp_header header;
    uint16_t version;
    uint16_t reserved1;
    uint32_t framing_cap;
    uint32_t bearer_cap;
    uint16_t max_channels;
    uint16_t firmware_rev;
    uint8_t hostname[64];
    uint8_t vendor[64];
};

struct pptp_start_rply {
    struct pptp_header header;
    uint16_t version;
    uint8_t result_code;
    uint8_t error_code;
    uint32_t framing_cap;
    uint32_t bearer_cap;
    uint16_t max_channels;
    uint16_t firmware_rev;
    uint8_t hostname[64];
    uint8_t vendor[64];
};

struct pptp_call_rqst {
    struct pptp_header header;
    uint16_t call_id;
    uint16_t call_serial;
    uint32_t min_bps;
    uint32_t max_bps;
    uint32_t bearer_type;
    uint32_t framing_type;
    uint16_t recv_window;
    uint16_t packet_delay;
    uint16_t phone_len;
    uint16_t reserved1;
    uint8_t phone_num[64];
    uint8_t subaddress[64];
};

struct pptp_call_rply {
    struct pptp_header header;
    uint16_t call_id;
    uint16_t peer_call_id;
    uint8_t result_code;
    uint8_t error_code;
    uint16_t cause_code;
    uint32_t connect_speed;
    uint16_t recv_window;
    uint16_t packet_delay;
    uint32_t physical_channel;
};

struct gre_header {
    uint8_t flags;
    uint8_t ver;
    uint16_t protocol;
    uint16_t payload_len;
    uint16_t call_id;
};

struct nat_ip_hdr {
    uint8_t ip_hl:4, ip_v:4;
    uint8_t ip_tos;
    uint16_t ip_len;
    uint16_t ip_id;
    uint16_t ip_off;
    uint8_t ip_ttl;
    uint8_t ip_p;
    uint16_t ip_sum;
    uint32_t ip_src;
    uint32_t ip_dst;
};

struct nat_udp_hdr {
    uint16_t uh_sport;
    uint16_t uh_dport;
    uint16_t uh_ulen;
    uint16_t uh_sum;
};
#pragma pack(pop)

struct loopback_tunnel {
    int active;
    int client_fd;
    int upstream_fd;
    int state; // 0: CONNECT header, 1: Connecting, 2: Relaying
    char connect_buf[1024];
    int connect_len;
    unsigned char client_to_upstream_buf[32768];
    int client_to_upstream_len;
    unsigned char upstream_to_client_buf[32768];
    int upstream_to_client_len;
};

static struct loopback_tunnel tunnels[MAX_TUNNELS];

typedef struct {
    struct tcp_pcb *pcb;
    int real_fd;
    int state;
    char dest_ip[16];
    uint16_t dest_port;

    uint8_t to_real_buf[32768];
    int to_real_len;
    int connect_req_len;

    uint8_t from_real_buf[32768];
    int from_real_len;

    time_t last_activity;
    int proxy_eof;
} tcp_bridge_t;

static tcp_bridge_t conns[MAX_CONNS];

typedef struct {
    uint32_t client_ip;
    uint16_t client_port;
    uint32_t server_ip;
    uint16_t tx_id;
    time_t timestamp;
    int active;
} dns_req_t;

static dns_req_t dns_reqs[MAX_DNS_REQS];

struct proxy_session sessions[MAX_SESSIONS];
int max_session_idx = -1;

uint32_t checksum_accumulate(const void *addr, int count);
uint16_t checksum_fold(uint32_t sum);
uint16_t checksum(uint16_t *addr, int count);
uint16_t ip_checksum_simple(unsigned char *ip, int len);
uint16_t udp_checksum_simple(uint32_t src_ip, uint32_t dst_ip, unsigned char *udp, int len);

int send_client_ip(int gre_fd, struct sockaddr_in *client_sin, uint16_t call_id, unsigned char *ip_packet, int len);
int send_client_ipv4(int gre_fd, struct sockaddr_in *client_sin, uint16_t call_id, unsigned char *ip_packet, int len);
void handle_ppp(int gre_fd, struct sockaddr_in *client_sin, uint16_t call_id, unsigned char *ppp, int len, time_t now);
void write_proc_file(const char *path, const char *val);
void disable_rp_filter();

struct proxy_session* find_session(uint32_t client_ip, uint16_t port, uint32_t ip, uint16_t srv_port, int is_udp, time_t now);
struct proxy_session* create_session(uint32_t client_ip, uint16_t port, uint32_t ip, uint16_t srv_port, int is_udp, time_t now);
void update_max_session_idx();
void handle_client_ip_native_nat(int gre_fd, struct sockaddr_in *client_sin, uint16_t call_id, unsigned char *payload, int len, time_t now);

int find_physical_interface_and_ip(struct in_addr *ip_out, char *ifname_out, size_t max_len);
int get_interface_name_by_ip(struct in_addr ip, char *ifname_out, size_t max_len);

static err_t pptp_netif_init(struct netif *netif);
static err_t pptp_netif_output(struct netif *netif, struct pbuf *p, const ip4_addr_t *ipaddr);
static void close_bridge(tcp_bridge_t *cb, const char *reason);
static void handle_dns_packet(unsigned char *ip_pkt, int len);

static void close_tunnel(struct loopback_tunnel *t) {
    if (t->client_fd >= 0) close(t->client_fd);
    if (t->upstream_fd >= 0) close(t->upstream_fd);
    t->active = 0;
    t->client_fd = -1;
    t->upstream_fd = -1;
    t->state = 0;
    t->connect_len = 0;
    t->client_to_upstream_len = 0;
    t->upstream_to_client_len = 0;
}

uint32_t checksum_accumulate(const void *addr, int count) {
    uint32_t sum = 0;
    const unsigned char *ptr = (const unsigned char *)addr;
    if (((uintptr_t)ptr & 1) == 0) {
        const uint16_t *w = (const uint16_t *)ptr;
        while (count > 1) {
            sum += ntohs(*w++);
            count -= 2;
        }
        ptr = (const unsigned char *)w;
    } else {
        while (count > 1) {
            sum += (ptr[0] << 8) | ptr[1];
            ptr += 2;
            count -= 2;
        }
    }
    if (count > 0) {
        sum += (ptr[0] << 8);
    }
    return sum;
}

uint16_t checksum_fold(uint32_t sum) {
    while (sum >> 16) {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    return htons((uint16_t)(~sum));
}

uint16_t checksum(uint16_t *addr, int count) {
    return checksum_fold(checksum_accumulate(addr, count));
}

uint16_t ip_checksum_simple(unsigned char *ip, int len) {
    uint32_t sum = 0;
    for (int i = 0; i < len; i += 2) {
        sum += (ip[i] << 8) | ip[i + 1];
    }
    while (sum >> 16) {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    return ~sum & 0xFFFF;
}

uint16_t udp_checksum_simple(uint32_t src_ip, uint32_t dst_ip, unsigned char *udp, int len) {
    uint32_t sum = 0;
    unsigned char src[4], dst[4];
    memcpy(src, &src_ip, 4);
    memcpy(dst, &dst_ip, 4);

    sum += (src[0] << 8) | src[1];
    sum += (src[2] << 8) | src[3];
    sum += (dst[0] << 8) | dst[1];
    sum += (dst[2] << 8) | dst[3];
    sum += IPPROTO_UDP;
    sum += len;

    for (int i = 0; i < len; i += 2) {
        if (i + 1 < len) {
            sum += (udp[i] << 8) | udp[i + 1];
        } else {
            sum += (udp[i] << 8);
        }
    }
    while (sum >> 16) {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    return ~sum & 0xFFFF;
}

void update_max_session_idx() {
    int new_max = -1;
    for (int i = 0; i < MAX_SESSIONS; i++) {
        if (sessions[i].active) {
            new_max = i;
        }
    }
    max_session_idx = new_max;
}

struct proxy_session* find_session(uint32_t client_ip, uint16_t port, uint32_t ip, uint16_t srv_port, int is_udp, time_t now) {
    for (int i = 0; i <= max_session_idx; i++) {
        if (sessions[i].active && sessions[i].client_ip == client_ip &&
            sessions[i].client_port == port && sessions[i].server_ip == ip &&
            sessions[i].server_port == srv_port && sessions[i].is_udp == is_udp) {
            sessions[i].last_activity = now;
            return &sessions[i];
        }
    }
    return NULL;
}

struct proxy_session* create_session(uint32_t client_ip, uint16_t port, uint32_t ip, uint16_t srv_port, int is_udp, time_t now) {
    for (int i = 0; i < MAX_SESSIONS; i++) {
        if (!sessions[i].active) {
            sessions[i].client_ip = client_ip;
            sessions[i].client_port = port;
            sessions[i].server_ip = ip;
            sessions[i].server_port = srv_port;
            sessions[i].is_udp = is_udp;
            sessions[i].active = 1;
            sessions[i].fd = -1;
            sessions[i].local_loopback_port = 0;
            sessions[i].connecting = 0;
            sessions[i].last_activity = now;
            sessions[i].client_closed = 0;
            sessions[i].server_closed = 0;
            if (i > max_session_idx) {
                max_session_idx = i;
            }
            LOGI("[NAT] Created active proxy session slot %d (is_udp=%d)", i, is_udp);
            return &sessions[i];
        }
    }
    return NULL;
}

static void close_bridge(tcp_bridge_t *cb, const char *reason) {
    if (cb == NULL || cb->state == 0) return;
    LOGI("[LWIP_BRIDGE] Closing connection %s:%d (Reason: %s)", cb->dest_ip, cb->dest_port, reason);

    if (cb->real_fd >= 0) {
        close(cb->real_fd);
        cb->real_fd = -1;
    }
    if (cb->pcb != NULL) {
        tcp_arg(cb->pcb, NULL);
        tcp_recv(cb->pcb, NULL);
        tcp_err(cb->pcb, NULL);
        tcp_sent(cb->pcb, NULL);
        if (tcp_close(cb->pcb) != ERR_OK) {
            tcp_abort(cb->pcb);
        }
        cb->pcb = NULL;
    }
    cb->state = 0;
    cb->to_real_len = 0;
    cb->from_real_len = 0;
    cb->proxy_eof = 0;
}

static err_t lwip_tcp_recv_cb(void *arg, struct tcp_pcb *pcb, struct pbuf *p, err_t err) {
    (void)err;
    tcp_bridge_t *cb = (tcp_bridge_t *)arg;
    if (cb == NULL || cb->state == 0) {
        if (p != NULL) pbuf_free(p);
        return ERR_VAL;
    }

    if (p == NULL) {
        close_bridge(cb, "Client FIN received");
        return ERR_OK;
    }

    //LOGD("[LWIP_BRIDGE] Interceptor read %d bytes (targeting %s:%d)", p->tot_len, cb->dest_ip, cb->dest_port);

    if (cb->to_real_len + p->tot_len <= (int)sizeof(cb->to_real_buf)) {
        pbuf_copy_partial(p, cb->to_real_buf + cb->to_real_len, p->tot_len, 0);
        cb->to_real_len += p->tot_len;
        tcp_recved(pcb, p->tot_len);
        pbuf_free(p);
        cb->last_activity = time(NULL);
        return ERR_OK;
    } else {
        LOGE("[LWIP_BRIDGE] Buffer overflow! Closing slot.");
        pbuf_free(p);
        close_bridge(cb, "Saturated buffer");
        return ERR_ABRT;
    }
}

static void lwip_tcp_err_cb(void *arg, err_t err) {
    tcp_bridge_t *cb = (tcp_bridge_t *)arg;
    if (cb != NULL) {
        cb->pcb = NULL;
        char reason[64];
        snprintf(reason, sizeof(reason), "lwIP TCP err (code=%d)", err);
        close_bridge(cb, reason);
    }
}

static err_t tcp_accept_callback(void *arg, struct tcp_pcb *newpcb, err_t err) {
    (void)arg;
    if (newpcb == NULL || err != ERR_OK) return ERR_VAL;

    tcp_bridge_t *cb = NULL;
    int slot = -1;
    for (int i = 0; i < MAX_CONNS; i++) {
        if (conns[i].state == 0) {
            cb = &conns[i];
            slot = i;
            break;
        }
    }

    if (cb == NULL) {
        LOGE("[LWIP_BRIDGE] Dropping incoming connection. All tunnels busy.");
        tcp_abort(newpcb);
        return ERR_ABRT;
    }

    cb->pcb = newpcb;
    ipaddr_ntoa_r(&newpcb->local_ip, cb->dest_ip, sizeof(cb->dest_ip));
    cb->dest_port = newpcb->local_port;

    cb->to_real_len = snprintf((char*)cb->to_real_buf, sizeof(cb->to_real_buf),
                               "CONNECT %s:%d HTTP/1.1\r\n\r\n", cb->dest_ip, cb->dest_port);
    cb->connect_req_len = cb->to_real_len;
    cb->from_real_len = 0;
    cb->last_activity = time(NULL);
    cb->proxy_eof = 0;

    LOGI("[LWIP_BRIDGE] Intercepted connection to %s:%d (Slot %d)", cb->dest_ip, cb->dest_port, slot);

    cb->real_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (cb->real_fd < 0) {
        LOGE("[LWIP_BRIDGE] Bridge socket failure: %s", strerror(errno));
        tcp_abort(newpcb);
        return ERR_ABRT;
    }

    fcntl(cb->real_fd, F_SETFL, O_NONBLOCK);

    tcp_arg(newpcb, cb);
    tcp_recv(newpcb, lwip_tcp_recv_cb);
    tcp_err(newpcb, lwip_tcp_err_cb);

    struct sockaddr_in proxy_addr;
    memset(&proxy_addr, 0, sizeof(proxy_addr));
    proxy_addr.sin_family = AF_INET;
    proxy_addr.sin_port = htons(PROXY_PORT);
    proxy_addr.sin_addr.s_addr = inet_addr("127.0.0.1");

    LOGD("[LWIP_BRIDGE] Routing proxy connection on loopback fd %d", cb->real_fd);
    connect(cb->real_fd, (struct sockaddr *)&proxy_addr, sizeof(proxy_addr));
    cb->state = 1;

    return ERR_OK;
}

static void handle_dns_packet(unsigned char *ip_pkt, int len) {
    int ip_hdr_len = (ip_pkt[0] & 0x0F) * 4;
    unsigned char *udp_hdr = ip_pkt + ip_hdr_len;
    unsigned char *dns_payload = udp_hdr + 8;
    int dns_len = len - ip_hdr_len - 8;

    if (dns_len < 2) return;

    uint16_t tx_id = (dns_payload[0] << 8) | dns_payload[1];

    uint32_t client_ip;
    memcpy(&client_ip, ip_pkt + 12, 4);
    uint16_t client_port = (udp_hdr[0] << 8) | udp_hdr[1];

    uint32_t server_ip;
    memcpy(&server_ip, ip_pkt + 16, 4);

    int slot = -1;
    time_t now = time(NULL);
    for (int i = 0; i < MAX_DNS_REQS; i++) {
        if (!dns_reqs[i].active || (now - dns_reqs[i].timestamp > 10)) {
            slot = i;
            break;
        }
    }

    if (slot != -1) {
        LOGI("[DNS] Intercepting DNS Query ID %04x to localhost:5353", tx_id);
        dns_reqs[slot].client_ip = client_ip;
        dns_reqs[slot].client_port = client_port;
        dns_reqs[slot].server_ip = server_ip;
        dns_reqs[slot].tx_id = tx_id;
        dns_reqs[slot].timestamp = now;
        dns_reqs[slot].active = 1;

        struct sockaddr_in forward_sin;
        memset(&forward_sin, 0, sizeof(forward_sin));
        forward_sin.sin_family = AF_INET;
        forward_sin.sin_addr.s_addr = inet_addr("127.0.0.1");
        forward_sin.sin_port = htons(5353);

        sendto(real_dns_fd, dns_payload, dns_len, 0, (struct sockaddr *)&forward_sin, sizeof(forward_sin));
    }
}

void handle_client_ip_native_nat(int gre_fd, struct sockaddr_in *client_sin, uint16_t call_id, unsigned char *payload, int len, time_t now) {
    struct nat_ip_hdr *ip = (struct nat_ip_hdr *)payload;
    if (ip->ip_v != 4) return;

    int ip_hdr_len = ip->ip_hl * 4;
    unsigned char *transport = payload + ip_hdr_len;
    int transport_len = ntohs(ip->ip_len) - ip_hdr_len;

    if (ip->ip_p == IPPROTO_UDP) {
        struct nat_udp_hdr *udp = (struct nat_udp_hdr *)transport;
        uint16_t sport = ntohs(udp->uh_sport);
        uint16_t dport = ntohs(udp->uh_dport);
        unsigned char *udp_payload = transport + sizeof(struct nat_udp_hdr);
        int udp_payload_len = transport_len - sizeof(struct nat_udp_hdr);

        struct proxy_session *s = find_session(ip->ip_src, sport, ip->ip_dst, dport, 1, now);
        if (!s) {
            s = create_session(ip->ip_src, sport, ip->ip_dst, dport, 1, now);
        }
        if (!s) return;

        if (s->fd == -1) {
            s->fd = socket(AF_INET, SOCK_DGRAM, 0);
            if (s->fd >= 0) {
                fcntl(s->fd, F_SETFL, O_NONBLOCK);
                struct sockaddr_in bind_sin;
                memset(&bind_sin, 0, sizeof(bind_sin));
                bind_sin.sin_family = AF_INET;
                bind_sin.sin_addr = local_physical_addr;
                bind_sin.sin_port = 0;
                bind(s->fd, (struct sockaddr *)&bind_sin, sizeof(bind_sin));

                (void)setsockopt(s->fd, SOL_SOCKET, SO_BINDTODEVICE, physical_ifname, strlen(physical_ifname) + 1);
                LOGI("[NAT_UDP] Session socket %d explicitly bound to %s", s->fd, physical_ifname);
            }
        }
        if (s->fd != -1 && udp_payload_len > 0) {
            struct sockaddr_in dest_sin;
            dest_sin.sin_family = AF_INET;
            dest_sin.sin_addr.s_addr = ip->ip_dst;
            dest_sin.sin_port = htons(dport);
            sendto(s->fd, udp_payload, udp_payload_len, 0, (struct sockaddr *)&dest_sin, sizeof(dest_sin));
        }
    }
}

static err_t pptp_netif_output(struct netif *netif, struct pbuf *p, const ip4_addr_t *ipaddr) {
    (void)netif;
    (void)ipaddr;
    if (gre_fd < 0) return ERR_IF;

    static unsigned char send_buf[4096];
    if (p->tot_len > sizeof(send_buf)) {
        LOGE("[LWIP] Interceptor payload too large! (%d)", p->tot_len);
        return ERR_MEM;
    }
    pbuf_copy_partial(p, send_buf, p->tot_len, 0);

    //LOGD("[LWIP] Dispatching local Interceptor packet back over VPN tunnel. len=%d", p->tot_len);
    send_client_ipv4(gre_fd, &client_ctrl_sin, active_call_id, send_buf, p->tot_len);
    return ERR_OK;
}

static err_t pptp_netif_init(struct netif *netif) {
    netif->name[0] = 'p';
    netif->name[1] = 'p';
    netif->output = pptp_netif_output;
    netif->mtu = 1360;
    LOGI("[LWIP] Virtual netif init. MTU set to %u", netif->mtu);
    return ERR_OK;
}

int find_physical_interface_and_ip(struct in_addr *ip_out, char *ifname_out, size_t max_len) {
    int sd = socket(AF_INET, SOCK_DGRAM, 0);
    if (sd < 0) return 0;

    struct ifconf ifc;
    struct ifreq ifr[32];
    ifc.ifc_len = sizeof(ifr);
    ifc.ifc_buf = (caddr_t)ifr;

    if (ioctl(sd, SIOCGIFCONF, &ifc) == 0) {
        int ifc_num = ifc.ifc_len / sizeof(struct ifreq);
        for (int i = 0; i < ifc_num; ++i) {
            if (ifr[i].ifr_addr.sa_family != AF_INET) {
                continue;
            }
            struct sockaddr_in *sin = (struct sockaddr_in *)&ifr[i].ifr_addr;
            uint32_t ip_h = ntohl(sin->sin_addr.s_addr);

            if ((ip_h & 0xFF000000) == 0x7F000000) {
                continue;
            }

            if (strncmp(ifr[i].ifr_name, "lo", 2) == 0 ||
                strncmp(ifr[i].ifr_name, "ppp", 3) == 0 ||
                strncmp(ifr[i].ifr_name, "tun", 3) == 0 ||
                strncmp(ifr[i].ifr_name, "tap", 3) == 0) {
                continue;
            }

            *ip_out = sin->sin_addr;
            strncpy(ifname_out, ifr[i].ifr_name, max_len);
            ifname_out[max_len - 1] = '\0';
            close(sd);
            return 1;
        }
    }
    close(sd);
    return 0;
}

int get_interface_name_by_ip(struct in_addr ip, char *ifname_out, size_t max_len) {
    int sd = socket(AF_INET, SOCK_DGRAM, 0);
    if (sd < 0) return 0;

    struct ifconf ifc;
    struct ifreq ifr[32];
    ifc.ifc_len = sizeof(ifr);
    ifc.ifc_buf = (caddr_t)ifr;

    if (ioctl(sd, SIOCGIFCONF, &ifc) == 0) {
        int ifc_num = ifc.ifc_len / sizeof(struct ifreq);
        for (int i = 0; i < ifc_num; ++i) {
            if (ifr[i].ifr_addr.sa_family != AF_INET) {
                continue;
            }
            struct sockaddr_in *sin = (struct sockaddr_in *)&ifr[i].ifr_addr;
            if (sin->sin_addr.s_addr == ip.s_addr) {
                strncpy(ifname_out, ifr[i].ifr_name, max_len);
                ifname_out[max_len - 1] = '\0';
                close(sd);
                return 1;
            }
        }
    }
    close(sd);
    return 0;
}

int send_client_ip(int gre_fd, struct sockaddr_in *client_sin, uint16_t call_id, unsigned char *ip_packet, int len) {
    unsigned char header[32];
    struct gre_header *gre = (struct gre_header *)header;
    gre->flags = 0x30;
    gre->ver = 1;
    gre->protocol = htons(0x880B);
    gre->call_id = htons(call_id);

    uint32_t seq = htonl(global_seq++);
    memcpy(header + 8, &seq, 4);

    int offset = 12;
    if (has_recv_gre_seq) {
        gre->ver |= 0x80;
        uint32_t ack_val = htonl(highest_recv_gre_seq);
        memcpy(header + 12, &ack_val, 4);
        offset += 4;
    }

    header[offset] = 0xFF;
    header[offset + 1] = 0x03;
    offset += 2;

    gre->payload_len = htons(offset - (has_recv_gre_seq ? 16 : 12) + len);

    struct iovec iov[2];
    iov[0].iov_base = header;
    iov[0].iov_len = offset;
    iov[1].iov_base = ip_packet;
    iov[1].iov_len = len;

    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_name = client_sin;
    msg.msg_namelen = sizeof(*client_sin);
    msg.msg_iov = iov;
    msg.msg_iovlen = 2;

    int attempts = 0;
    while (attempts < 50) {
        int s_ret = sendmsg(gre_fd, &msg, 0);
        if (s_ret >= 0) {
            return s_ret;
        }
        if (errno == EAGAIN || errno == EWOULDBLOCK || errno == ENOBUFS) {
            usleep(1000);
            attempts++;
            continue;
        }
        if (errno == EINTR) {
            continue;
        }
        return s_ret;
    }
    return -1;
}

int send_client_ipv4(int gre_fd, struct sockaddr_in *client_sin, uint16_t call_id, unsigned char *ip_packet, int len) {
    unsigned char ppp_packet[4096];
    ppp_packet[0] = 0x00;
    ppp_packet[1] = 0x21;
    memcpy(ppp_packet + 2, ip_packet, len);
    return send_client_ip(gre_fd, client_sin, call_id, ppp_packet, len + 2);
}

void handle_ppp(int gre_fd, struct sockaddr_in *client_sin, uint16_t call_id, unsigned char *ppp, int len, time_t now) {
    if (len < 2) return;

    if (ppp[0] == 0xFF && ppp[1] == 0x03) {
        ppp += 2;
        len -= 2;
        if (len < 2) return;
    }

    uint16_t protocol = (ppp[0] << 8) | ppp[1];
    unsigned char *payload = ppp + 2;
    int payload_len = len - 2;

    if (protocol == 0xC021) {
        unsigned char code = payload[0];
        unsigned char id = payload[1];

        LOGI("[PPP_LCP] Received: code=%d, id=%d", code, id);

        if (code == 1) {
            int offset = 4;
            int has_pfc_acfc = 0;
            unsigned char reject_options[128];
            int reject_len = 0;

            while (offset < payload_len) {
                unsigned char opt_type = payload[offset];
                unsigned char opt_len = payload[offset + 1];
                if (opt_len < 2 || offset + opt_len > payload_len) break;

                if (opt_type == 7 || opt_type == 8) {
                    has_pfc_acfc = 1;
                    memcpy(reject_options + reject_len, payload + offset, opt_len);
                    reject_len += opt_len;
                }
                offset += opt_len;
            }

            if (has_pfc_acfc) {
                unsigned char reject_packet[256];
                reject_packet[0] = 0xC0; reject_packet[1] = 0x21;
                reject_packet[2] = 4;    reject_packet[3] = id;

                uint16_t lcp_packet_len = reject_len + 4;
                reject_packet[4] = (unsigned char)((lcp_packet_len >> 8) & 0xFF);
                reject_packet[5] = (unsigned char)(lcp_packet_len & 0xFF);
                memcpy(reject_packet + 6, reject_options, reject_len);

                LOGI("[PPP_LCP] Rejecting compression parameters");
                send_client_ip(gre_fd, client_sin, call_id, reject_packet, reject_len + 6);
            } else {
                unsigned char ack[128];
                ack[0] = 0xC0; ack[1] = 0x21;
                ack[2] = 2;    ack[3] = id;
                memcpy(ack + 4, payload + 2, payload_len - 2);
                LOGI("[PPP_LCP] Acknowledging baseline params");
                send_client_ip(gre_fd, client_sin, call_id, ack, payload_len + 2);
                lcp_sent_ack = 1;

                if (!lcp_sent_req) {
                    unsigned char req[] = {
                        0xC0, 0x21,
                        1, 1,
                        0, 10,
                        5, 6, 0x11, 0x22, 0x33, 0x44
                    };
                    send_client_ip(gre_fd, client_sin, call_id, req, sizeof(req));
                    lcp_sent_req = 1;
                }
            }
        }
        else if (code == 2) {
            LOGI("[PPP_LCP] Config Ack received");
            lcp_got_ack = 1;
        }
        else if (code == 3 || code == 4) {
            unsigned char empty_req[] = {
                0xC0, 0x21,
                1, (unsigned char)(id + 1),
                0, 4
            };
            send_client_ip(gre_fd, client_sin, call_id, empty_req, sizeof(empty_req));
            lcp_sent_req = 1;
        }
        else if (code == 5) {
            unsigned char reply[128];
            reply[0] = 0xC0; reply[1] = 0x21;
            reply[2] = 6;    reply[3] = id;
            reply[4] = 0;    reply[5] = 4;
            send_client_ip(gre_fd, client_sin, call_id, reply, 4);
        }
        else if (code == 9) {
            unsigned char reply[128];
            reply[0] = 0xC0; reply[1] = 0x21;
            reply[2] = 10;   reply[3] = id;
            memcpy(reply + 4, payload + 2, payload_len - 2);
            send_client_ip(gre_fd, client_sin, call_id, reply, payload_len + 2);
        }
    }
    else if (protocol == 0xC023) {
        unsigned char code = payload[0];
        unsigned char id = payload[1];

        if (code == 1) {
            unsigned char pap_ack[32];
            pap_ack[0] = 0xC0; pap_ack[1] = 0x23;
            pap_ack[2] = 2;    pap_ack[3] = id;
            pap_ack[4] = 0;    pap_ack[5] = 12;
            pap_ack[6] = 7;
            memcpy(pap_ack + 7, "Success", 7);
            LOGI("[PPP_PAP] Pap handshake accept");
            send_client_ip(gre_fd, client_sin, call_id, pap_ack, 14);
        }
    }
    else if (protocol == 0xC223) {
        unsigned char code = payload[0];
        unsigned char id = payload[1];

        if (code == 2) {
            unsigned char chap_ack[32];
            chap_ack[0] = 0xC2; chap_ack[1] = 0x23;
            chap_ack[2] = 3;    chap_ack[3] = id;
            chap_ack[4] = 0;    chap_ack[5] = 8;
            memcpy(chap_ack + 6, "OK", 2);
            LOGI("[PPP_CHAP] Chap handshake accept");
            send_client_ip(gre_fd, client_sin, call_id, chap_ack, 8);
        }
    }
    else if (protocol == 0x8021) {
        unsigned char code = payload[0];
        unsigned char id = payload[1];

        LOGI("[PPP_IPCP] IPCP payload code=%d id=%d", code, id);

        if (code == 1) {
            int offset = 4;
            int need_nak = 0;

            while (offset < payload_len) {
                unsigned char opt_type = payload[offset];
                unsigned char opt_len = payload[offset + 1];
                if (opt_len < 2 || offset + opt_len > payload_len) break;

                if (opt_type == 3 || opt_type == 129 || opt_type == 131) {
                    uint32_t val = 0;
                    memcpy(&val, payload + offset + 2, 4);
                    if (val == 0) {
                        need_nak = 1;
                    }
                }
                offset += opt_len;
            }

            if (need_nak) {
                unsigned char nak[128];
                nak[0] = 0x80; nak[1] = 0x21;
                nak[2] = 3;    nak[3] = id;

                int nak_len = 6;

                nak[nak_len] = 3; nak[nak_len + 1] = 6;
                uint32_t ip_val = inet_addr(CLIENT_IP_STR);
                memcpy(nak + nak_len + 2, &ip_val, 4);
                nak_len += 6;

                nak[nak_len] = 129; nak[nak_len + 1] = 6;
                uint32_t dns1_val = inet_addr("8.8.8.8");
                memcpy(nak + nak_len + 2, &dns1_val, 4);
                nak_len += 6;

                nak[nak_len] = 131; nak[nak_len + 1] = 6;
                uint32_t dns2_val = inet_addr("8.8.4.4");
                memcpy(nak + nak_len + 2, &dns2_val, 4);
                nak_len += 6;

                uint16_t ipcp_packet_len = nak_len - 2;
                nak[4] = (unsigned char)((ipcp_packet_len >> 8) & 0xFF);
                nak[5] = (unsigned char)(ipcp_packet_len & 0xFF);

                send_client_ip(gre_fd, client_sin, call_id, nak, nak_len);
            } else {
                unsigned char ack[128];
                ack[0] = 0x80; ack[1] = 0x21;
                ack[2] = 2;    ack[3] = id;
                memcpy(ack + 4, payload + 2, payload_len - 2);
                send_client_ip(gre_fd, client_sin, call_id, ack, payload_len + 2);
                ipcp_sent_ack = 1;

                if (!ipcp_sent_req) {
                    unsigned char s_req[] = {
                        0x80, 0x21,
                        1, 1,
                        0, 10,
                        3, 6, 10, 0, 0, 1
                    };
                    send_client_ip(gre_fd, client_sin, call_id, s_req, sizeof(s_req));
                    ipcp_sent_req = 1;
                }
            }
        }
        else if (code == 2) {
            ipcp_got_ack = 1;
        }
        else if (code == 5) {
            unsigned char reply[128];
            reply[0] = 0x80; reply[1] = 0x21;
            reply[2] = 6;    reply[3] = id;
            reply[4] = 0;    reply[5] = 4;
            send_client_ip(gre_fd, client_sin, call_id, reply, 4);
        }
    }
    else if (protocol == 0x0021) {
        int is_udp = 0;
        int is_dns_query = 0;
        uint16_t sport = 0, dport = 0;

        if (payload_len >= 20) {
            uint8_t ip_v = (payload[0] >> 4) & 0x0F;
            uint8_t ip_p = payload[9];
            int ip_hdr_len = (payload[0] & 0x0F) * 4;

            if (ip_v == 4) {
                if (ip_p == 17 && payload_len >= ip_hdr_len + 8) {
                    is_udp = 1;
                    unsigned char *udp_hdr = payload + ip_hdr_len;
                    sport = (udp_hdr[0] << 8) | udp_hdr[1];
                    dport = (udp_hdr[2] << 8) | udp_hdr[3];

                    if (dport == 53 && !(sport >= 24000 && sport <= 24999)) {
                        is_dns_query = 1;
                    }
                } else if (ip_p == 6 && payload_len >= ip_hdr_len + 4) {
                    unsigned char *tcp_hdr = payload + ip_hdr_len;
                    sport = (tcp_hdr[0] << 8) | tcp_hdr[1];
                    dport = (tcp_hdr[2] << 8) | tcp_hdr[3];
                }
            }
        }

        int is_java_proxy_outbound = (is_udp && (sport >= 24000 && sport <= 24999));

        if (is_java_proxy_outbound) {
            handle_client_ip_native_nat(gre_fd, client_sin, call_id, payload, payload_len, now);
        } else {
            if (is_dns_query) {
                handle_dns_packet(payload, payload_len);
            } else if (!is_udp) {
                struct pbuf *p = pbuf_alloc(PBUF_RAW, payload_len, PBUF_POOL);
                if (p != NULL) {
                    pbuf_take(p, payload, payload_len);
                    if (pptp_netif.input(p, &pptp_netif) != ERR_OK) {
                        pbuf_free(p);
                    }
                }
            }
        }
    }
}

void write_proc_file(const char *path, const char *val) {
    FILE *f = fopen(path, "w");
    if (f) {
        fprintf(f, "%s\n", val);
        fclose(f);
    }
}

void disable_rp_filter() {
    write_proc_file("/proc/sys/net/ipv4/conf/all/rp_filter", "0");
    write_proc_file("/proc/sys/net/ipv4/conf/default/rp_filter", "0");
    write_proc_file("/proc/sys/net/ipv4/conf/lo/rp_filter", "0");
}

int main() {
    disable_rp_filter();
    memset(conns, 0, sizeof(conns));
    memset(dns_reqs, 0, sizeof(dns_reqs));
    memset(sessions, 0, sizeof(sessions));
    memset(tunnels, 0, sizeof(tunnels));

    lwip_init();

    ip4_addr_t ipaddr, netmask, gw;
    ip4addr_aton(SERVER_IP_STR, &ipaddr);
    IP4_ADDR(&netmask, 255, 255, 255, 0);
    ip4addr_aton(SERVER_IP_STR, &gw);

    netif_add(&pptp_netif, &ipaddr, &netmask, &gw, NULL, pptp_netif_init, ip_input);
    netif_set_up(&pptp_netif);
    netif_set_link_up(&pptp_netif);
    netif_set_default(&pptp_netif);

    struct tcp_pcb *listen_pcb_443 = tcp_new();
    if (listen_pcb_443 != NULL) {
        if (tcp_bind(listen_pcb_443, IP_ADDR_ANY, 443) == ERR_OK) {
            listen_pcb_443 = tcp_listen(listen_pcb_443);
            tcp_accept(listen_pcb_443, tcp_accept_callback);
            LOGI("[LWIP] Virtual listener active on port 443");
        }
    }

    struct tcp_pcb *listen_pcb_80 = tcp_new();
    if (listen_pcb_80 != NULL) {
        if (tcp_bind(listen_pcb_80, IP_ADDR_ANY, 80) == ERR_OK) {
            listen_pcb_80 = tcp_listen(listen_pcb_80);
            tcp_accept(listen_pcb_80, tcp_accept_callback);
            LOGI("[LWIP] Virtual listener active on port 80");
        }
    }

    real_dns_fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (real_dns_fd >= 0) {
        fcntl(real_dns_fd, F_SETFL, O_NONBLOCK);
        struct sockaddr_in dns_bind_sin;
        memset(&dns_bind_sin, 0, sizeof(dns_bind_sin));
        dns_bind_sin.sin_family = AF_INET;
        dns_bind_sin.sin_addr.s_addr = inet_addr("127.0.0.1");
        dns_bind_sin.sin_port = 0;
        bind(real_dns_fd, (struct sockaddr *)&dns_bind_sin, sizeof(dns_bind_sin));
    }

    bypass_proxy_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (bypass_proxy_fd >= 0) {
        int opt_bypass = 1;
        setsockopt(bypass_proxy_fd, SOL_SOCKET, SO_REUSEADDR, &opt_bypass, sizeof(opt_bypass));
        struct sockaddr_in bypass_sin;
        bypass_sin.sin_family = AF_INET;
        bypass_sin.sin_addr.s_addr = inet_addr("127.0.0.1");
        bypass_sin.sin_port = htons(BYPASS_PROXY_PORT);
        if (bind(bypass_proxy_fd, (struct sockaddr *)&bypass_sin, sizeof(bypass_sin)) == 0) {
            listen(bypass_proxy_fd, 15);
            fcntl(bypass_proxy_fd, F_SETFL, O_NONBLOCK);
            LOGI("[BYPASS_PROXY] Bypass Proxy Active on 127.0.0.1:%d", BYPASS_PROXY_PORT);
        } else {
            LOGE("[BYPASS_PROXY] Port bind failed: %s", strerror(errno));
        }
    }

    int tcp_fd = socket(AF_INET, SOCK_STREAM, 0);
    int opt = 1;
    setsockopt(tcp_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));
    struct sockaddr_in server_sin;
    server_sin.sin_family = AF_INET;
    server_sin.sin_addr.s_addr = INADDR_ANY;
    server_sin.sin_port = htons(PPTP_PORT);
    bind(tcp_fd, (struct sockaddr *)&server_sin, sizeof(server_sin));
    listen(tcp_fd, 5);
    LOGI("[PPTP_CTRL] Server listening on %d", PPTP_PORT);

    gre_fd = socket(AF_INET, SOCK_RAW, IPPROTO_GRE);
    if (gre_fd < 0) {
        LOGE("GRE creation failed: %s", strerror(errno));
        exit(1);
    }
    fcntl(gre_fd, F_SETFL, O_NONBLOCK);

    int udp_res_fd = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in res_sin;
    res_sin.sin_family = AF_INET;
    res_sin.sin_addr.s_addr = inet_addr("127.0.0.1");
    res_sin.sin_port = htons(UDP_RESOLVER_PORT);
    bind(udp_res_fd, (struct sockaddr *)&res_sin, sizeof(res_sin));

    static time_t last_reap_time = 0;

    while (1) {
        time_t now = time(NULL);

        if (now - last_reap_time >= 5) {
            last_reap_time = now;
            for (int i = 0; i < MAX_CONNS; i++) {
                if (conns[i].state > 0) {
                    if (now - conns[i].last_activity > 60) {
                        close_bridge(&conns[i], "Idle connection cleanup");
                    }
                }
            }

            int closed_any = 0;
            for (int i = 0; i <= max_session_idx; i++) {
                if (sessions[i].active) {
                    int idle_limit = sessions[i].is_udp ? 20 : 30;
                    if (now - sessions[i].last_activity > idle_limit) {
                        if (sessions[i].fd != -1) {
                            close(sessions[i].fd);
                            sessions[i].fd = -1;
                        }
                        sessions[i].active = 0;
                        closed_any = 1;
                    }
                }
            }
            if (closed_any) {
                update_max_session_idx();
            }
        }

        fd_set fds;
        fd_set write_fds;
        FD_ZERO(&fds);
        FD_ZERO(&write_fds);

        int max_fd = tcp_fd;
        FD_SET(tcp_fd, &fds);
        FD_SET(gre_fd, &fds);
        if (udp_res_fd >= 0) FD_SET(udp_res_fd, &fds);
        if (real_dns_fd >= 0) FD_SET(real_dns_fd, &fds);
        if (bypass_proxy_fd >= 0) {
            FD_SET(bypass_proxy_fd, &fds);
            if (bypass_proxy_fd > max_fd) max_fd = bypass_proxy_fd;
        }

        if (gre_fd > max_fd) max_fd = gre_fd;
        if (udp_res_fd > max_fd) max_fd = udp_res_fd;
        if (real_dns_fd > max_fd) max_fd = real_dns_fd;

        if (client_ctrl_fd != -1) {
            FD_SET(client_ctrl_fd, &fds);
            if (client_ctrl_fd > max_fd) max_fd = client_ctrl_fd;
        }

        for (int i = 0; i < MAX_CONNS; i++) {
            if (conns[i].state > 0 && conns[i].real_fd >= 0) {
                if (conns[i].from_real_len < (int)sizeof(conns[i].from_real_buf) && !conns[i].proxy_eof) {
                    FD_SET(conns[i].real_fd, &fds);
                }
                if (conns[i].state == 1 || conns[i].state == 2 || (conns[i].state == 4 && conns[i].to_real_len > 0)) {
                    FD_SET(conns[i].real_fd, &write_fds);
                }
                if (conns[i].real_fd > max_fd) max_fd = conns[i].real_fd;
            }
        }

        for (int i = 0; i <= max_session_idx; i++) {
            if (sessions[i].active && sessions[i].fd != -1) {
                if (sessions[i].connecting) {
                    FD_SET(sessions[i].fd, &write_fds);
                } else if (!sessions[i].server_closed) {
                    FD_SET(sessions[i].fd, &fds);
                }
                if (sessions[i].fd > max_fd) max_fd = sessions[i].fd;
            }
        }

        for (int i = 0; i < MAX_TUNNELS; i++) {
            if (tunnels[i].active) {
                if (tunnels[i].state == 0) {
                    FD_SET(tunnels[i].client_fd, &fds);
                    if (tunnels[i].client_fd > max_fd) max_fd = tunnels[i].client_fd;
                } else if (tunnels[i].state == 1) {
                    FD_SET(tunnels[i].upstream_fd, &write_fds);
                    if (tunnels[i].upstream_fd > max_fd) max_fd = tunnels[i].upstream_fd;
                } else if (tunnels[i].state == 2) {
                    if (tunnels[i].client_to_upstream_len < (int)sizeof(tunnels[i].client_to_upstream_buf)) {
                        FD_SET(tunnels[i].client_fd, &fds);
                        if (tunnels[i].client_fd > max_fd) max_fd = tunnels[i].client_fd;
                    }
                    if (tunnels[i].client_to_upstream_len > 0) {
                        FD_SET(tunnels[i].upstream_fd, &write_fds);
                        if (tunnels[i].upstream_fd > max_fd) max_fd = tunnels[i].upstream_fd;
                    }
                    if (tunnels[i].upstream_to_client_len < (int)sizeof(tunnels[i].upstream_to_client_buf)) {
                        FD_SET(tunnels[i].upstream_fd, &fds);
                        if (tunnels[i].upstream_fd > max_fd) max_fd = tunnels[i].upstream_fd;
                    }
                    if (tunnels[i].upstream_to_client_len > 0) {
                        FD_SET(tunnels[i].client_fd, &write_fds);
                        if (tunnels[i].client_fd > max_fd) max_fd = tunnels[i].client_fd;
                    }
                }
            }
        }

        struct timeval tv = { 0, 10000 };
        int s_ret = select(max_fd + 1, &fds, &write_fds, NULL, &tv);

        sys_check_timeouts();

        if (s_ret < 0) continue;

        if (bypass_proxy_fd >= 0 && FD_ISSET(bypass_proxy_fd, &fds)) {
            struct sockaddr_in c_sin;
            socklen_t c_len = sizeof(c_sin);
            int client_fd = accept(bypass_proxy_fd, (struct sockaddr *)&c_sin, &c_len);
            if (client_fd >= 0) {
                fcntl(client_fd, F_SETFL, O_NONBLOCK);
                int found = 0;
                for (int i = 0; i < MAX_TUNNELS; i++) {
                    if (!tunnels[i].active) {
                        memset(&tunnels[i], 0, sizeof(struct loopback_tunnel));
                        tunnels[i].active = 1;
                        tunnels[i].client_fd = client_fd;
                        tunnels[i].upstream_fd = -1;
                        tunnels[i].state = 0;
                        found = 1;
                        LOGI("[BYPASS_PROXY] Accepted bypass tunnel on fd %d", client_fd);
                        break;
                    }
                }
                if (!found) {
                    close(client_fd);
                }
            }
        }

        for (int i = 0; i < MAX_TUNNELS; i++) {
            if (!tunnels[i].active) continue;

            if (tunnels[i].state == 0 && FD_ISSET(tunnels[i].client_fd, &fds)) {
                int rem = sizeof(tunnels[i].connect_buf) - tunnels[i].connect_len - 1;
                int r = read(tunnels[i].client_fd, tunnels[i].connect_buf + tunnels[i].connect_len, rem);
                if (r <= 0) {
                    close_tunnel(&tunnels[i]);
                } else {
                    tunnels[i].connect_len += r;
                    tunnels[i].connect_buf[tunnels[i].connect_len] = '\0';
                    char *endOfHeader = strstr(tunnels[i].connect_buf, "\r\n\r\n");
                    if (endOfHeader) {
                        char host[256] = {0};
                        int port = 0;
                        if (sscanf(tunnels[i].connect_buf, "CONNECT %255[^:]:%d", host, &port) == 2) {
                            int u_fd = socket(AF_INET, SOCK_STREAM, 0);
                            if (u_fd < 0) {
                                close_tunnel(&tunnels[i]);
                            } else {
                                fcntl(u_fd, F_SETFL, O_NONBLOCK);
                                struct sockaddr_in b_sin;
                                memset(&b_sin, 0, sizeof(b_sin));
                                b_sin.sin_family = AF_INET;
                                b_sin.sin_addr = local_physical_addr;
                                b_sin.sin_port = 0;
                                bind(u_fd, (struct sockaddr *)&b_sin, sizeof(b_sin));
                                setsockopt(u_fd, SOL_SOCKET, SO_BINDTODEVICE, physical_ifname, strlen(physical_ifname) + 1);

                                struct sockaddr_in u_sin;
                                memset(&u_sin, 0, sizeof(u_sin));
                                u_sin.sin_family = AF_INET;
                                u_sin.sin_port = htons(port);
                                u_sin.sin_addr.s_addr = inet_addr(host);
                                if (u_sin.sin_addr.s_addr == INADDR_NONE) {
                                    struct hostent *he = gethostbyname(host);
                                    if (he && he->h_addr_list[0]) {
                                        memcpy(&u_sin.sin_addr, he->h_addr_list[0], sizeof(struct in_addr));
                                    } else {
                                        LOGE("[BYPASS_PROXY] Resolve fail for %s", host);
                                        close_tunnel(&tunnels[i]);
                                        continue;
                                    }
                                }

                                LOGI("[BYPASS_PROXY] Establishing physical bridge target %s:%d", inet_ntoa(u_sin.sin_addr), port);
                                connect(u_fd, (struct sockaddr *)&u_sin, sizeof(u_sin));
                                tunnels[i].upstream_fd = u_fd;
                                tunnels[i].state = 1;
                            }
                        } else {
                            close_tunnel(&tunnels[i]);
                        }
                    } else if (tunnels[i].connect_len >= (int)sizeof(tunnels[i].connect_buf) - 1) {
                        close_tunnel(&tunnels[i]);
                    }
                }
            }

            if (tunnels[i].state == 1 && FD_ISSET(tunnels[i].upstream_fd, &write_fds)) {
                int err = 0;
                socklen_t len = sizeof(err);
                if (getsockopt(tunnels[i].upstream_fd, SOL_SOCKET, SO_ERROR, &err, &len) < 0 || err != 0) {
                    LOGE("[BYPASS_PROXY] Upstream physical connect failed: %s", strerror(err));
                    close_tunnel(&tunnels[i]);
                } else {
                    LOGI("[BYPASS_PROXY] Relays established successfully.");
                    const char *resp = "HTTP/1.1 200 Connection Established\r\n\r\n";
                    write(tunnels[i].client_fd, resp, strlen(resp));
                    tunnels[i].state = 2;
                }
            }

            if (tunnels[i].state == 2) {
                if (FD_ISSET(tunnels[i].client_fd, &fds)) {
                    int rem = sizeof(tunnels[i].client_to_upstream_buf) - tunnels[i].client_to_upstream_len;
                    int r = read(tunnels[i].client_fd, tunnels[i].client_to_upstream_buf + tunnels[i].client_to_upstream_len, rem);
                    if (r < 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
                        close_tunnel(&tunnels[i]);
                        continue;
                    } else if (r == 0) {
                        close_tunnel(&tunnels[i]);
                        continue;
                    } else if (r > 0) {
                        tunnels[i].client_to_upstream_len += r;
                    }
                }
                if (FD_ISSET(tunnels[i].upstream_fd, &write_fds) && tunnels[i].client_to_upstream_len > 0) {
                    int w = write(tunnels[i].upstream_fd, tunnels[i].client_to_upstream_buf, tunnels[i].client_to_upstream_len);
                    if (w < 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
                        close_tunnel(&tunnels[i]);
                        continue;
                    } else if (w > 0) {
                        memmove(tunnels[i].client_to_upstream_buf, tunnels[i].client_to_upstream_buf + w, tunnels[i].client_to_upstream_len - w);
                        tunnels[i].client_to_upstream_len -= w;
                    }
                }
                if (FD_ISSET(tunnels[i].upstream_fd, &fds)) {
                    int rem = sizeof(tunnels[i].upstream_to_client_buf) - tunnels[i].upstream_to_client_len;
                    int r = read(tunnels[i].upstream_fd, tunnels[i].upstream_to_client_buf + tunnels[i].upstream_to_client_len, rem);
                    if (r < 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
                        close_tunnel(&tunnels[i]);
                        continue;
                    } else if (r == 0) {
                        close_tunnel(&tunnels[i]);
                        continue;
                    } else if (r > 0) {
                        tunnels[i].upstream_to_client_len += r;
                    }
                }
                if (FD_ISSET(tunnels[i].client_fd, &write_fds) && tunnels[i].upstream_to_client_len > 0) {
                    int w = write(tunnels[i].client_fd, tunnels[i].upstream_to_client_buf, tunnels[i].upstream_to_client_len);
                    if (w < 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
                        close_tunnel(&tunnels[i]);
                        continue;
                    } else if (w > 0) {
                        memmove(tunnels[i].upstream_to_client_buf, tunnels[i].upstream_to_client_buf + w, tunnels[i].upstream_to_client_len - w);
                        tunnels[i].upstream_to_client_len -= w;
                    }
                }
            }
        }

        for (int i = 0; i <= max_session_idx; i++) {
            if (sessions[i].active && sessions[i].fd != -1 && sessions[i].connecting && FD_ISSET(sessions[i].fd, &write_fds)) {
                int err = 0;
                socklen_t len = sizeof(err);
                if (getsockopt(sessions[i].fd, SOL_SOCKET, SO_ERROR, &err, &len) < 0 || err != 0) {
                    close(sessions[i].fd);
                    sessions[i].fd = -1;
                    sessions[i].active = 0;
                    update_max_session_idx();
                } else {
                    sessions[i].connecting = 0;
                    struct sockaddr_in local_sin;
                    socklen_t local_len = sizeof(local_sin);
                    if (getsockname(sessions[i].fd, (struct sockaddr *)&local_sin, &local_len) == 0) {
                        sessions[i].local_loopback_port = ntohs(local_sin.sin_port);
                    }
                }
            }
        }

        for (int i = 0; i < MAX_CONNS; i++) {
            tcp_bridge_t *cb = &conns[i];
            if (cb->state == 0 || cb->real_fd < 0) continue;

            if (FD_ISSET(cb->real_fd, &write_fds)) {
                cb->last_activity = now;
                if (cb->state == 1) {
                    int error = 0;
                    socklen_t len = sizeof(error);
                    getsockopt(cb->real_fd, SOL_SOCKET, SO_ERROR, &error, &len);
                    if (error == 0) {
                        cb->state = 2;
                        LOGI("[LWIP_BRIDGE] Loopback connected. Handshaking proxy CONNECT.");
                    } else {
                        close_bridge(cb, "Handshake failed");
                        continue;
                    }
                }

                if (cb->state == 2 && cb->connect_req_len > 0) {
                    ssize_t sent = write(cb->real_fd, cb->to_real_buf, cb->connect_req_len);
                    if (sent > 0) {
                        memmove(cb->to_real_buf, cb->to_real_buf + sent, cb->to_real_len - sent);
                        cb->to_real_len -= sent;
                        cb->connect_req_len -= sent;
                    } else if (sent < 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
                        close_bridge(cb, "CONNECT write failed");
                        continue;
                    }
                }

                if (cb->state == 4 && cb->to_real_len > 0) {
                    ssize_t sent = write(cb->real_fd, cb->to_real_buf, cb->to_real_len);
                    if (sent > 0) {
                        //LOGD("[LWIP_BRIDGE] Loopback output relayed %zd bytes", sent);
                        memmove(cb->to_real_buf, cb->to_real_buf + sent, cb->to_real_len - sent);
                        cb->to_real_len -= sent;
                    } else if (sent < 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
                        close_bridge(cb, "Relay write failed");
                        continue;
                    }
                }
            }

            if (FD_ISSET(cb->real_fd, &fds)) {
                cb->last_activity = now;
                if (cb->state == 2) {
                    uint8_t resp_buf[256];
                    ssize_t recved = read(cb->real_fd, resp_buf, sizeof(resp_buf) - 1);
                    if (recved > 0) {
                        resp_buf[recved] = '\0';
                        if (strstr((char*)resp_buf, "200") != NULL || strstr((char*)resp_buf, "\r\n\r\n") != NULL) {
                            LOGI("[LWIP_BRIDGE] Bridge Active (200 status OK).");
                            cb->state = 4;
                        }
                    } else if (recved == 0 || (recved < 0 && errno != EAGAIN && errno != EWOULDBLOCK)) {
                        close_bridge(cb, "Proxy handshakes closed");
                        continue;
                    }
                } else {
                    int remaining = (int)sizeof(cb->from_real_buf) - cb->from_real_len;
                    ssize_t recved = read(cb->real_fd, cb->from_real_buf + cb->from_real_len, remaining);
                    if (recved > 0) {
                        cb->from_real_len += recved;
                    } else if (recved == 0) {
                        cb->proxy_eof = 1;
                    } else if (recved < 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
                        close_bridge(cb, "Socket bridge read failure");
                        continue;
                    }
                }
            }

            if (cb->state == 4 && cb->from_real_len > 0 && cb->pcb != NULL) {
                u16_t snd_buf_space = tcp_sndbuf(cb->pcb);
                int to_write = cb->from_real_len;
                if (to_write > snd_buf_space) {
                    to_write = snd_buf_space;
                }
                if (to_write > 0) {
                    err_t err = tcp_write(cb->pcb, cb->from_real_buf, (u16_t)to_write, TCP_WRITE_FLAG_COPY);
                    if (err == ERR_OK) {
                        tcp_output(cb->pcb);
                        memmove(cb->from_real_buf, cb->from_real_buf + to_write, cb->from_real_len - to_write);
                        cb->from_real_len -= to_write;
                    }
                }
            }

            if (cb->state == 4 && cb->proxy_eof && cb->from_real_len == 0) {
                close_bridge(cb, "Buffer fully drained cleanly");
                continue;
            }
        }

        if (FD_ISSET(tcp_fd, &fds)) {
            socklen_t len = sizeof(client_ctrl_sin);
            int new_fd = accept(tcp_fd, (struct sockaddr *)&client_ctrl_sin, &len);
            if (new_fd >= 0) {
                if (client_ctrl_fd != -1) close(client_ctrl_fd);
                client_ctrl_fd = new_fd;
                LOGI("[PPTP_CTRL] Accepted connection on socket %d from %s:%u",
                     new_fd, inet_ntoa(client_ctrl_sin.sin_addr), ntohs(client_ctrl_sin.sin_port));

                for (int i = 0; i < MAX_CONNS; i++) {
                    close_bridge(&conns[i], "PPTP link renegotiated");
                }
                for (int i = 0; i < MAX_TUNNELS; i++) {
                    close_tunnel(&tunnels[i]);
                }

                lcp_sent_req = 0;
                lcp_got_ack = 0;
                lcp_sent_ack = 0;
                ipcp_sent_req = 0;
                ipcp_got_ack = 0;
                ipcp_sent_ack = 0;
                has_recv_gre_seq = 0;
                highest_recv_gre_seq = 0;

                struct sockaddr_in local_physical_sin;
                socklen_t local_physical_len = sizeof(local_physical_sin);
                if (getsockname(client_ctrl_fd, (struct sockaddr *)&local_physical_sin, &local_physical_len) == 0) {
                    uint32_t ip_h = ntohl(local_physical_sin.sin_addr.s_addr);

                    if ((ip_h & 0xFF000000) == 0x7F000000) {
                        if (find_physical_interface_and_ip(&local_physical_addr, physical_ifname, sizeof(physical_ifname))) {
                            LOGI("[PPTP_CTRL] Virtual router configuration bound: IP=%s, Device=%s", inet_ntoa(local_physical_addr), physical_ifname);
                        } else {
                            local_physical_addr = local_physical_sin.sin_addr;
                            strcpy(physical_ifname, "lo");
                        }
                    } else {
                        local_physical_addr = local_physical_sin.sin_addr;
                        if (!get_interface_name_by_ip(local_physical_addr, physical_ifname, sizeof(physical_ifname))) {
                            strcpy(physical_ifname, "wlan0");
                        }
                    }
                }
            }
        }

        if (client_ctrl_fd != -1 && FD_ISSET(client_ctrl_fd, &fds)) {
            unsigned char buf[1024];
            int r = recv(client_ctrl_fd, buf, sizeof(buf), 0);
            if (r <= 0) {
                close(client_ctrl_fd);
                client_ctrl_fd = -1;
            } else {
                if (r >= (int)sizeof(struct pptp_header)) {
                    struct pptp_header *hdr = (struct pptp_header *)buf;
                    uint16_t type = ntohs(hdr->ctrl_type);
                    uint32_t magic = ntohl(hdr->magic);

                    if (magic == 0x1A2B3C4D) {
                        if (type == 1) {
                            struct pptp_start_rply reply;
                            memset(&reply, 0, sizeof(reply));
                            reply.header.length = htons(sizeof(reply));
                            reply.header.pptp_type = htons(1);
                            reply.header.magic = htonl(0x1A2B3C4D);
                            reply.header.ctrl_type = htons(2);
                            reply.version = htons(0x0100);
                            reply.result_code = 1;
                            reply.framing_cap = htonl(3);
                            reply.bearer_cap = htonl(3);
                            reply.max_channels = htons(1);
                            reply.firmware_rev = htons(1);

                            send(client_ctrl_fd, &reply, sizeof(reply), 0);
                        }
                        else if (type == 7) {
                            struct pptp_call_rqst *req = (struct pptp_call_rqst *)buf;
                            active_call_id = ntohs(req->call_id);

                            struct pptp_call_rply reply;
                            memset(&reply, 0, sizeof(reply));
                            reply.header.length = htons(sizeof(reply));
                            reply.header.pptp_type = htons(1);
                            reply.header.magic = htonl(0x1A2B3C4D);
                            reply.header.ctrl_type = htons(8);
                            reply.call_id = htons(0xBEEF);
                            reply.peer_call_id = req->call_id;
                            reply.result_code = 1;
                            reply.connect_speed = htonl(100000000);
                            reply.recv_window = htons(64);

                            send(client_ctrl_fd, &reply, sizeof(reply), 0);
                        }
                    }
                }
            }
        }

        if (real_dns_fd >= 0 && FD_ISSET(real_dns_fd, &fds)) {
            unsigned char dns_reply[1024];
            struct sockaddr_in reply_sin;
            socklen_t reply_len = sizeof(reply_sin);
            int r = recvfrom(real_dns_fd, dns_reply, sizeof(dns_reply), 0, (struct sockaddr *)&reply_sin, &reply_len);
            if (r >= 2) {
                uint16_t tx_id = (dns_reply[0] << 8) | dns_reply[1];
                for (int i = 0; i < MAX_DNS_REQS; i++) {
                    if (dns_reqs[i].active && dns_reqs[i].tx_id == tx_id) {
                        unsigned char ip_reply_pkt[2048];
                        int total_len = 20 + 8 + r;

                        ip_reply_pkt[0] = 0x45;
                        ip_reply_pkt[1] = 0x00;
                        ip_reply_pkt[2] = (total_len >> 8) & 0xFF;
                        ip_reply_pkt[3] = total_len & 0xFF;
                        ip_reply_pkt[4] = 0x00;
                        ip_reply_pkt[5] = 0x00;
                        ip_reply_pkt[6] = 0x40;
                        ip_reply_pkt[7] = 0x00;
                        ip_reply_pkt[8] = 64;
                        ip_reply_pkt[9] = 17;
                        ip_reply_pkt[10] = 0x00;
                        ip_reply_pkt[11] = 0x00;

                        uint32_t dns_server_ip = dns_reqs[i].server_ip;
                        memcpy(ip_reply_pkt + 12, &dns_server_ip, 4);
                        memcpy(ip_reply_pkt + 16, &dns_reqs[i].client_ip, 4);

                        uint16_t ip_chk = ip_checksum_simple(ip_reply_pkt, 20);
                        ip_reply_pkt[10] = (ip_chk >> 8) & 0xFF;
                        ip_reply_pkt[11] = ip_chk & 0xFF;

                        int udp_offset = 20;
                        ip_reply_pkt[udp_offset] = 0x00;
                        ip_reply_pkt[udp_offset + 1] = 53;
                        ip_reply_pkt[udp_offset + 2] = (dns_reqs[i].client_port >> 8) & 0xFF;
                        ip_reply_pkt[udp_offset + 3] = dns_reqs[i].client_port & 0xFF;
                        int udp_len = 8 + r;
                        ip_reply_pkt[udp_offset + 4] = (udp_len >> 8) & 0xFF;
                        ip_reply_pkt[udp_offset + 5] = udp_len & 0xFF;
                        ip_reply_pkt[udp_offset + 6] = 0x00;
                        ip_reply_pkt[udp_offset + 7] = 0x00;

                        memcpy(ip_reply_pkt + 28, dns_reply, r);

                        uint16_t udp_chk = udp_checksum_simple(dns_server_ip, dns_reqs[i].client_ip, ip_reply_pkt + 20, udp_len);
                        ip_reply_pkt[udp_offset + 6] = (udp_chk >> 8) & 0xFF;
                        ip_reply_pkt[udp_offset + 7] = udp_chk & 0xFF;

                        send_client_ipv4(gre_fd, &client_ctrl_sin, active_call_id, ip_reply_pkt, total_len);

                        dns_reqs[i].active = 0;
                        break;
                    }
                }
            }
        }

        for (int i = 0; i <= max_session_idx; i++) {
            if (sessions[i].active && sessions[i].fd >= 0 && FD_ISSET(sessions[i].fd, &fds)) {
                sessions[i].last_activity = now;

                if (sessions[i].is_udp) {
                    unsigned char recv_buf[2048];
                    struct sockaddr_in sender_sin;
                    socklen_t sender_len = sizeof(sender_sin);
                    int r = recvfrom(sessions[i].fd, recv_buf, sizeof(recv_buf), 0, (struct sockaddr *)&sender_sin, &sender_len);
                    if (r > 0) {
                        unsigned char ip_reply_pkt[4096];
                        int total_len = 20 + 8 + r;

                        ip_reply_pkt[0] = 0x45;
                        ip_reply_pkt[1] = 0x00;
                        ip_reply_pkt[2] = (total_len >> 8) & 0xFF;
                        ip_reply_pkt[3] = total_len & 0xFF;
                        ip_reply_pkt[4] = 0x00;
                        ip_reply_pkt[5] = 0x00;
                        ip_reply_pkt[6] = 0x40;
                        ip_reply_pkt[7] = 0x00;
                        ip_reply_pkt[8] = 64;
                        ip_reply_pkt[9] = 17;
                        ip_reply_pkt[10] = 0x00;
                        ip_reply_pkt[11] = 0x00;

                        memcpy(ip_reply_pkt + 12, &sessions[i].server_ip, 4);
                        memcpy(ip_reply_pkt + 16, &sessions[i].client_ip, 4);

                        uint16_t ip_chk = ip_checksum_simple(ip_reply_pkt, 20);
                        ip_reply_pkt[10] = (ip_chk >> 8) & 0xFF;
                        ip_reply_pkt[11] = ip_chk & 0xFF;

                        int udp_offset = 20;
                        ip_reply_pkt[udp_offset] = (sessions[i].server_port >> 8) & 0xFF;
                        ip_reply_pkt[udp_offset + 1] = sessions[i].server_port & 0xFF;
                        ip_reply_pkt[udp_offset + 2] = (sessions[i].client_port >> 8) & 0xFF;
                        ip_reply_pkt[udp_offset + 3] = sessions[i].client_port & 0xFF;
                        int udp_len = 8 + r;
                        ip_reply_pkt[udp_offset + 4] = (udp_len >> 8) & 0xFF;
                        ip_reply_pkt[udp_offset + 5] = udp_len & 0xFF;
                        ip_reply_pkt[udp_offset + 6] = 0x00;
                        ip_reply_pkt[udp_offset + 7] = 0x00;

                        memcpy(ip_reply_pkt + 28, recv_buf, r);

                        uint16_t udp_chk = udp_checksum_simple(sessions[i].server_ip, sessions[i].client_ip, ip_reply_pkt + 20, udp_len);
                        ip_reply_pkt[udp_offset + 6] = (udp_chk >> 8) & 0xFF;
                        ip_reply_pkt[udp_offset + 7] = udp_chk & 0xFF;

                        send_client_ipv4(gre_fd, &client_ctrl_sin, active_call_id, ip_reply_pkt, total_len);
                    }
                }
            }
        }

        if (udp_res_fd >= 0 && FD_ISSET(udp_res_fd, &fds)) {
            unsigned char req_buf[4];
            struct sockaddr_in sender_sin;
            socklen_t sender_len = sizeof(sender_sin);
            int received = recvfrom(udp_res_fd, req_buf, sizeof(req_buf), 0, (struct sockaddr *)&sender_sin, &sender_len);
            if (received >= 2) {
                uint16_t query_port = (req_buf[0] << 8) | req_buf[1];
                char resp_str[64] = "0.0.0.0:0";
                for (int i = 0; i <= max_session_idx; i++) {
                    if (sessions[i].active && sessions[i].local_loopback_port == query_port) {
                        struct in_addr addr;
                        addr.s_addr = sessions[i].server_ip;
                        sprintf(resp_str, "%s:%d", inet_ntoa(addr), sessions[i].server_port);
                        break;
                    }
                }
                sendto(udp_res_fd, resp_str, strlen(resp_str), 0, (struct sockaddr *)&sender_sin, sender_len);
            }
        }

        if (FD_ISSET(gre_fd, &fds)) {
            unsigned char packet[4096];
            struct sockaddr_in src_sin;
            socklen_t src_len = sizeof(src_sin);
            int r = recvfrom(gre_fd, packet, sizeof(packet), 0, (struct sockaddr *)&src_sin, &src_len);

            if (r > 20) {
                if (src_sin.sin_addr.s_addr == client_ctrl_sin.sin_addr.s_addr) {
                    struct ip_hdr_struc {
                        uint8_t ip_hl:4, ip_v:4;
                        uint8_t ip_tos;
                        uint16_t ip_len;
                        uint16_t ip_id;
                        uint16_t ip_off;
                        uint8_t ip_ttl;
                        uint8_t ip_p;
                        uint16_t ip_sum;
                        uint32_t ip_src;
                        uint32_t ip_dst;
                    } *outer_ip = (struct ip_hdr_struc *)packet;

                    int ip_len = outer_ip->ip_hl * 4;
                    unsigned char *gre_raw = packet + ip_len;
                    int gre_len = r - ip_len;

                    if (gre_len >= 8) {
                        struct gre_header *gre = (struct gre_header *)gre_raw;
                        uint8_t version = gre->ver & 0x0F;
                        if (version == 1 && ntohs(gre->protocol) == 0x880B) {
                            int payload_len = ntohs(gre->payload_len);
                            int offset = 8;
                            if (gre->flags & 0x10) offset += 4;
                            if (gre->ver & 0x80) offset += 4;

                            if (ntohs(gre->call_id) != 0xBEEF) {
                                continue;
                            }

                            if (gre->flags & 0x10) {
                                uint32_t seq_val;
                                memcpy(&seq_val, gre_raw + 8, 4);
                                seq_val = ntohl(seq_val);
                                if (!has_recv_gre_seq || seq_val > highest_recv_gre_seq) {
                                    highest_recv_gre_seq = seq_val;
                                    has_recv_gre_seq = 1;
                                }
                            }

                            if (offset + payload_len <= gre_len) {
                                handle_ppp(gre_fd, &client_ctrl_sin, active_call_id, gre_raw + offset, payload_len, now);
                            }
                        }
                    }
                }
            }
        }
    }
    return 0;
}