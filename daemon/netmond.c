/*
 * netmond — network monitor daemon
 *
 * Collects active connections from /proc/net/{tcp,tcp6,udp,udp6},
 * maps socket inodes to PIDs, resolves hostnames asynchronously,
 * tracks per-connection byte counters via NETLINK SOCK_DIAG,
 * and serves JSON over a Unix domain socket.
 */

#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdbool.h>
#include <errno.h>
#include <unistd.h>
#include <signal.h>
#include <time.h>
#include <fcntl.h>
#include <dirent.h>
#include <pthread.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/stat.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <linux/netlink.h>
#include <linux/sock_diag.h>
#include <linux/inet_diag.h>
#include <linux/tcp.h>
#include <linux/rtnetlink.h>

/* ── constants ─────────────────────────────────────────────────── */

#define MAX_CONNS       2048
#define MAX_IFACES      32
#define LOG_RING_SIZE   64
#define DNS_CACHE_SIZE  512
#define DNS_TTL_SEC     300
#define DNS_THREADS     2
#define TICK_MS         1500
#define COMM_LEN        64
#define HOST_LEN        256
#define SOCK_BACKLOG    4

/* TCP states from kernel */
static const char *tcp_state_names[] = {
    [0]  = "UNKNOWN",
    [1]  = "ESTABLISHED",
    [2]  = "SYN_SENT",
    [3]  = "SYN_RECV",
    [4]  = "FIN_WAIT1",
    [5]  = "FIN_WAIT2",
    [6]  = "TIME_WAIT",
    [7]  = "CLOSE",
    [8]  = "CLOSE_WAIT",
    [9]  = "LAST_ACK",
    [10] = "LISTEN",
    [11] = "CLOSING",
};
#define TCP_STATE_MAX 11

/* ── data structures ───────────────────────────────────────────── */

struct conn {
    int      family;         /* AF_INET / AF_INET6 */
    int      proto;          /* IPPROTO_TCP / IPPROTO_UDP */
    int      state;          /* TCP state or 0 */
    uint8_t  local_addr[16];
    uint16_t local_port;
    uint8_t  remote_addr[16];
    uint16_t remote_port;
    unsigned long inode;
    int      pid;
    char     comm[COMM_LEN];
    char     hostname[HOST_LEN];
    char     remote_str[INET6_ADDRSTRLEN];
    uint64_t rx_bytes;
    uint64_t tx_bytes;
    uint64_t rx_rate;        /* bytes/sec computed from delta */
    uint64_t tx_rate;
    /* previous snapshot for rate computation */
    uint64_t prev_rx;
    uint64_t prev_tx;
    bool     matched;        /* used during diffing */
};

struct iface_stats {
    char     name[32];
    uint64_t rx_bytes;
    uint64_t tx_bytes;
    uint64_t prev_rx;
    uint64_t prev_tx;
    uint64_t rx_rate;
    uint64_t tx_rate;
};

struct log_entry {
    uint64_t ts_ms;
    char     event[8];      /* "open" or "close" */
    char     comm[COMM_LEN];
    char     remote[HOST_LEN + 8]; /* host:port */
    char     proto[4];
};

struct dns_entry {
    uint8_t  addr[16];
    int      family;
    char     hostname[HOST_LEN];
    time_t   expires;
};

/* DNS work queue */
struct dns_request {
    uint8_t  addr[16];
    int      family;
    struct dns_request *next;
};

/* ── globals ───────────────────────────────────────────────────── */

static volatile sig_atomic_t g_running = 1;
static char g_sock_path[256];

/* connections */
static struct conn g_conns[MAX_CONNS];
static int         g_nconns;
static struct conn g_prev_conns[MAX_CONNS];
static int         g_nprev;

/* interfaces */
static struct iface_stats g_ifaces[MAX_IFACES];
static int                g_nifaces;
static uint64_t           g_agg_rx_rate;
static uint64_t           g_agg_tx_rate;

/* log ring */
static struct log_entry g_log[LOG_RING_SIZE];
static int              g_log_head;
static int              g_log_count;

/* DNS cache + work queue */
static struct dns_entry  g_dns_cache[DNS_CACHE_SIZE];
static int               g_dns_count;
static pthread_mutex_t   g_dns_mutex = PTHREAD_MUTEX_INITIALIZER;
static struct dns_request *g_dns_queue;
static pthread_cond_t    g_dns_cond = PTHREAD_COND_INITIALIZER;
static pthread_t         g_dns_threads[DNS_THREADS];

/* NETLINK sock_diag */
static int g_diag_fd = -1;
static bool g_diag_available;

/* ── helpers ───────────────────────────────────────────────────── */

static uint64_t now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return (uint64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static uint64_t mono_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static void sighandler(int sig) {
    (void)sig;
    g_running = 0;
}

static void addr_to_str(const uint8_t *addr, int family, char *buf, size_t len) {
    if (family == AF_INET) {
        inet_ntop(AF_INET, addr, buf, len);
    } else {
        inet_ntop(AF_INET6, addr, buf, len);
    }
}

/* parse hex-encoded address from /proc/net/tcp format (little-endian 32-bit words) */
static void parse_proc_addr(const char *hex, uint8_t *out, int family) {
    if (family == AF_INET) {
        uint32_t v = (uint32_t)strtoul(hex, NULL, 16);
        memcpy(out, &v, 4);
    } else {
        /* IPv6 in /proc is 4 little-endian 32-bit words */
        for (int i = 0; i < 4; i++) {
            char word[9];
            memcpy(word, hex + i * 8, 8);
            word[8] = 0;
            uint32_t v = (uint32_t)strtoul(word, NULL, 16);
            memcpy(out + i * 4, &v, 4);
        }
    }
}

static bool addr_is_zero(const uint8_t *a, int family) {
    int len = (family == AF_INET) ? 4 : 16;
    for (int i = 0; i < len; i++)
        if (a[i]) return false;
    return true;
}

static bool addr_eq(const uint8_t *a, const uint8_t *b, int family) {
    return memcmp(a, b, (family == AF_INET) ? 4 : 16) == 0;
}

static bool conn_same(const struct conn *a, const struct conn *b) {
    return a->family == b->family &&
           a->proto == b->proto &&
           a->local_port == b->local_port &&
           a->remote_port == b->remote_port &&
           addr_eq(a->local_addr, b->local_addr, a->family) &&
           addr_eq(a->remote_addr, b->remote_addr, a->family);
}

/* ── DNS cache & resolver ──────────────────────────────────────── */

static const char *dns_lookup(const uint8_t *addr, int family) {
    time_t now = time(NULL);
    pthread_mutex_lock(&g_dns_mutex);
    for (int i = 0; i < g_dns_count; i++) {
        if (g_dns_cache[i].family == family &&
            addr_eq(g_dns_cache[i].addr, addr, family)) {
            if (g_dns_cache[i].expires > now) {
                const char *h = g_dns_cache[i].hostname;
                pthread_mutex_unlock(&g_dns_mutex);
                return h;
            }
            /* expired — will re-queue */
            break;
        }
    }
    pthread_mutex_unlock(&g_dns_mutex);
    return NULL;
}

static void dns_store(const uint8_t *addr, int family, const char *hostname) {
    pthread_mutex_lock(&g_dns_mutex);
    /* update existing */
    for (int i = 0; i < g_dns_count; i++) {
        if (g_dns_cache[i].family == family &&
            addr_eq(g_dns_cache[i].addr, addr, family)) {
            snprintf(g_dns_cache[i].hostname, HOST_LEN, "%s", hostname);
            g_dns_cache[i].expires = time(NULL) + DNS_TTL_SEC;
            pthread_mutex_unlock(&g_dns_mutex);
            return;
        }
    }
    /* insert new */
    if (g_dns_count < DNS_CACHE_SIZE) {
        struct dns_entry *e = &g_dns_cache[g_dns_count++];
        e->family = family;
        memcpy(e->addr, addr, 16);
        snprintf(e->hostname, HOST_LEN, "%s", hostname);
        e->expires = time(NULL) + DNS_TTL_SEC;
    }
    pthread_mutex_unlock(&g_dns_mutex);
}

static void dns_enqueue(const uint8_t *addr, int family) {
    pthread_mutex_lock(&g_dns_mutex);
    /* skip if already queued */
    for (struct dns_request *r = g_dns_queue; r; r = r->next) {
        if (r->family == family && addr_eq(r->addr, addr, family)) {
            pthread_mutex_unlock(&g_dns_mutex);
            return;
        }
    }
    struct dns_request *req = malloc(sizeof(*req));
    if (!req) { pthread_mutex_unlock(&g_dns_mutex); return; }
    memcpy(req->addr, addr, 16);
    req->family = family;
    req->next = g_dns_queue;
    g_dns_queue = req;
    pthread_cond_signal(&g_dns_cond);
    pthread_mutex_unlock(&g_dns_mutex);
}

static void *dns_worker(void *arg) {
    (void)arg;
    while (g_running) {
        struct dns_request *req = NULL;
        pthread_mutex_lock(&g_dns_mutex);
        while (!g_dns_queue && g_running) {
            struct timespec ts;
            clock_gettime(CLOCK_REALTIME, &ts);
            ts.tv_sec += 1;
            pthread_cond_timedwait(&g_dns_cond, &g_dns_mutex, &ts);
        }
        if (!g_running) { pthread_mutex_unlock(&g_dns_mutex); break; }
        req = g_dns_queue;
        if (req) g_dns_queue = req->next;
        pthread_mutex_unlock(&g_dns_mutex);

        if (!req) continue;

        struct sockaddr_storage ss;
        memset(&ss, 0, sizeof(ss));
        socklen_t sslen;
        if (req->family == AF_INET) {
            struct sockaddr_in *s4 = (struct sockaddr_in *)&ss;
            s4->sin_family = AF_INET;
            memcpy(&s4->sin_addr, req->addr, 4);
            sslen = sizeof(*s4);
        } else {
            struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)&ss;
            s6->sin6_family = AF_INET6;
            memcpy(&s6->sin6_addr, req->addr, 16);
            sslen = sizeof(*s6);
        }

        char host[HOST_LEN];
        int rc = getnameinfo((struct sockaddr *)&ss, sslen,
                             host, sizeof(host), NULL, 0, NI_NAMEREQD);
        if (rc == 0 && host[0]) {
            dns_store(req->addr, req->family, host);
        } else {
            /* store IP string so we don't retry */
            char ipstr[INET6_ADDRSTRLEN];
            addr_to_str(req->addr, req->family, ipstr, sizeof(ipstr));
            dns_store(req->addr, req->family, ipstr);
        }
        free(req);
    }
    return NULL;
}

/* ── /proc/net parsers ─────────────────────────────────────────── */

static int parse_proc_net(const char *path, int family, int proto,
                          struct conn *out, int max) {
    FILE *f = fopen(path, "r");
    if (!f) return 0;

    char line[512];
    int n = 0;
    /* skip header */
    if (!fgets(line, sizeof(line), f)) { fclose(f); return 0; }

    while (fgets(line, sizeof(line), f) && n < max) {
        struct conn *c = &out[n];
        memset(c, 0, sizeof(*c));
        c->family = family;
        c->proto = proto;

        char local_addr_hex[40], remote_addr_hex[40];
        unsigned local_port, remote_port, state;
        unsigned long inode;

        /* sl local_address rem_address st ... inode */
        char *p = line;
        /* skip sl: */
        while (*p == ' ') p++;
        while (*p && *p != ' ') p++;
        while (*p == ' ') p++;

        /* local address:port */
        char *colon = strchr(p, ':');
        if (!colon) continue;
        int alen = (int)(colon - p);
        if (alen > (int)sizeof(local_addr_hex) - 1) continue;
        memcpy(local_addr_hex, p, alen);
        local_addr_hex[alen] = 0;
        p = colon + 1;
        local_port = (unsigned)strtoul(p, &p, 16);
        while (*p == ' ') p++;

        /* remote address:port */
        colon = strchr(p, ':');
        if (!colon) continue;
        alen = (int)(colon - p);
        if (alen > (int)sizeof(remote_addr_hex) - 1) continue;
        memcpy(remote_addr_hex, p, alen);
        remote_addr_hex[alen] = 0;
        p = colon + 1;
        remote_port = (unsigned)strtoul(p, &p, 16);
        while (*p == ' ') p++;

        /* state */
        state = (unsigned)strtoul(p, &p, 16);
        while (*p == ' ') p++;

        /* skip tx_queue:rx_queue, tr:tm->when, retrnsmt, uid, timeout */
        for (int skip = 0; skip < 5; skip++) {
            while (*p && *p != ' ') p++;
            while (*p == ' ') p++;
        }

        /* inode */
        inode = strtoul(p, NULL, 10);

        parse_proc_addr(local_addr_hex, c->local_addr, family);
        c->local_port = local_port;
        parse_proc_addr(remote_addr_hex, c->remote_addr, family);
        c->remote_port = remote_port;
        c->state = state;
        c->inode = inode;

        /* skip LISTEN and connections to nowhere */
        if (proto == IPPROTO_TCP && state == 10) continue;
        if (addr_is_zero(c->remote_addr, family) && remote_port == 0) continue;

        addr_to_str(c->remote_addr, family, c->remote_str, sizeof(c->remote_str));
        n++;
    }
    fclose(f);
    return n;
}

/* ── inode→PID mapping ─────────────────────────────────────────── */

static void map_inodes_to_pids(struct conn *conns, int n) {
    DIR *proc = opendir("/proc");
    if (!proc) return;

    struct dirent *de;
    while ((de = readdir(proc)) != NULL) {
        if (de->d_name[0] < '0' || de->d_name[0] > '9') continue;
        int pid = atoi(de->d_name);

        char fdpath[64];
        snprintf(fdpath, sizeof(fdpath), "/proc/%d/fd", pid);
        DIR *fddir = opendir(fdpath);
        if (!fddir) continue;

        char comm[COMM_LEN] = "";
        bool comm_read = false;

        struct dirent *fde;
        while ((fde = readdir(fddir)) != NULL) {
            char linkpath[128], target[128];
            snprintf(linkpath, sizeof(linkpath), "/proc/%d/fd/%s", pid, fde->d_name);
            ssize_t len = readlink(linkpath, target, sizeof(target) - 1);
            if (len <= 0) continue;
            target[len] = 0;

            if (strncmp(target, "socket:[", 8) != 0) continue;
            unsigned long sock_inode = strtoul(target + 8, NULL, 10);

            for (int i = 0; i < n; i++) {
                if (conns[i].inode == sock_inode) {
                    conns[i].pid = pid;
                    if (!comm_read) {
                        char cpath[64];
                        snprintf(cpath, sizeof(cpath), "/proc/%d/comm", pid);
                        FILE *cf = fopen(cpath, "r");
                        if (cf) {
                            if (fgets(comm, sizeof(comm), cf)) {
                                char *nl = strchr(comm, '\n');
                                if (nl) *nl = 0;
                            }
                            fclose(cf);
                        }
                        comm_read = true;
                    }
                    snprintf(conns[i].comm, COMM_LEN, "%s", comm);
                }
            }
        }
        closedir(fddir);
    }
    closedir(proc);
}

/* ── /proc/net/dev parser ──────────────────────────────────────── */

static void parse_net_dev(double elapsed_sec) {
    FILE *f = fopen("/proc/net/dev", "r");
    if (!f) return;

    char line[512];
    /* skip 2 header lines */
    fgets(line, sizeof(line), f);
    fgets(line, sizeof(line), f);

    int n = 0;
    g_agg_rx_rate = 0;
    g_agg_tx_rate = 0;

    while (fgets(line, sizeof(line), f) && n < MAX_IFACES) {
        char *p = line;
        while (*p == ' ') p++;
        char *colon = strchr(p, ':');
        if (!colon) continue;

        char name[32];
        int nlen = (int)(colon - p);
        if (nlen >= (int)sizeof(name)) nlen = sizeof(name) - 1;
        memcpy(name, p, nlen);
        name[nlen] = 0;

        /* skip loopback */
        if (strcmp(name, "lo") == 0) continue;

        p = colon + 1;
        uint64_t rx_bytes, tx_bytes;
        /* rx_bytes rx_packets rx_errs ... (8 fields) tx_bytes ... */
        unsigned long long vals[16];
        int vi = 0;
        while (*p && vi < 16) {
            while (*p == ' ') p++;
            if (!*p) break;
            vals[vi++] = strtoull(p, &p, 10);
        }
        if (vi < 10) continue;
        rx_bytes = vals[0];
        tx_bytes = vals[8];

        /* find or create entry */
        struct iface_stats *iface = NULL;
        for (int i = 0; i < g_nifaces; i++) {
            if (strcmp(g_ifaces[i].name, name) == 0) {
                iface = &g_ifaces[i];
                break;
            }
        }
        if (!iface) {
            if (g_nifaces >= MAX_IFACES) continue;
            iface = &g_ifaces[g_nifaces++];
            snprintf(iface->name, sizeof(iface->name), "%s", name);
            iface->prev_rx = rx_bytes;
            iface->prev_tx = tx_bytes;
        }

        if (elapsed_sec > 0.01) {
            uint64_t drx = rx_bytes - iface->prev_rx;
            uint64_t dtx = tx_bytes - iface->prev_tx;
            iface->rx_rate = (uint64_t)(drx / elapsed_sec);
            iface->tx_rate = (uint64_t)(dtx / elapsed_sec);
        }
        iface->prev_rx = iface->rx_bytes;
        iface->prev_tx = iface->tx_bytes;
        iface->rx_bytes = rx_bytes;
        iface->tx_bytes = tx_bytes;
        iface->prev_rx = rx_bytes;
        iface->prev_tx = tx_bytes;

        g_agg_rx_rate += iface->rx_rate;
        g_agg_tx_rate += iface->tx_rate;
        n++;
    }
    fclose(f);
}

/* ── NETLINK SOCK_DIAG for per-connection byte counters ────────── */

static void init_sock_diag(void) {
    g_diag_fd = socket(AF_NETLINK, SOCK_DGRAM, NETLINK_SOCK_DIAG);
    if (g_diag_fd < 0) {
        g_diag_available = false;
        return;
    }

    struct sockaddr_nl sa = { .nl_family = AF_NETLINK };
    if (bind(g_diag_fd, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
        close(g_diag_fd);
        g_diag_fd = -1;
        g_diag_available = false;
        return;
    }

    g_diag_available = true;
}

static void query_tcp_info(struct conn *conns, int n, double elapsed_sec) {
    if (!g_diag_available || g_diag_fd < 0) return;

    for (int i = 0; i < n; i++) {
        struct conn *c = &conns[i];
        if (c->proto != IPPROTO_TCP) continue;
        if (c->state != 1) continue; /* ESTABLISHED only */

        struct {
            struct nlmsghdr nlh;
            struct inet_diag_req_v2 req;
        } msg;
        memset(&msg, 0, sizeof(msg));

        msg.nlh.nlmsg_len = sizeof(msg);
        msg.nlh.nlmsg_type = SOCK_DIAG_BY_FAMILY;
        msg.nlh.nlmsg_flags = NLM_F_REQUEST;
        msg.req.sdiag_family = c->family;
        msg.req.sdiag_protocol = IPPROTO_TCP;
        msg.req.idiag_ext = (1 << (INET_DIAG_INFO - 1));
        msg.req.idiag_states = (1 << 1); /* ESTABLISHED */

        struct inet_diag_sockid *id = &msg.req.id;
        id->idiag_sport = htons(c->local_port);
        id->idiag_dport = htons(c->remote_port);
        if (c->family == AF_INET) {
            memcpy(id->idiag_src, c->local_addr, 4);
            memcpy(id->idiag_dst, c->remote_addr, 4);
        } else {
            memcpy(id->idiag_src, c->local_addr, 16);
            memcpy(id->idiag_dst, c->remote_addr, 16);
        }

        if (send(g_diag_fd, &msg, sizeof(msg), 0) < 0) continue;

        char buf[8192];
        ssize_t len = recv(g_diag_fd, buf, sizeof(buf), 0);
        if (len <= 0) continue;

        struct nlmsghdr *nlh = (struct nlmsghdr *)buf;
        if (!NLMSG_OK(nlh, (size_t)len)) continue;
        if (nlh->nlmsg_type == NLMSG_ERROR) continue;

        struct inet_diag_msg *diag = NLMSG_DATA(nlh);
        unsigned int rta_len = nlh->nlmsg_len - NLMSG_LENGTH(sizeof(*diag));
        struct rtattr *rta;
        for (rta = (struct rtattr *)(diag + 1);
             RTA_OK(rta, rta_len);
             rta = RTA_NEXT(rta, rta_len)) {
            if (rta->rta_type == INET_DIAG_INFO) {
                struct tcp_info *ti = RTA_DATA(rta);
                c->rx_bytes = ti->tcpi_bytes_received;
                c->tx_bytes = ti->tcpi_bytes_sent;
                if (elapsed_sec > 0.01) {
                    uint64_t drx = c->rx_bytes - c->prev_rx;
                    uint64_t dtx = c->tx_bytes - c->prev_tx;
                    c->rx_rate = (uint64_t)(drx / elapsed_sec);
                    c->tx_rate = (uint64_t)(dtx / elapsed_sec);
                }
                break;
            }
        }
    }
}

/* ── connection diffing & log ring ─────────────────────────────── */

static void log_push(const char *event, const struct conn *c) {
    struct log_entry *e = &g_log[g_log_head % LOG_RING_SIZE];
    e->ts_ms = now_ms();
    snprintf(e->event, sizeof(e->event), "%s", event);
    snprintf(e->comm, COMM_LEN, "%s", c->comm[0] ? c->comm : "?");

    const char *host = c->hostname[0] ? c->hostname : c->remote_str;
    snprintf(e->remote, sizeof(e->remote), "%s:%u", host, c->remote_port);
    snprintf(e->proto, sizeof(e->proto), "%s",
             c->proto == IPPROTO_TCP ? "tcp" : "udp");

    g_log_head++;
    if (g_log_count < LOG_RING_SIZE) g_log_count++;
}

static void diff_connections(void) {
    /* mark all current as unmatched */
    for (int i = 0; i < g_nconns; i++) g_conns[i].matched = false;

    /* find closed connections */
    for (int i = 0; i < g_nprev; i++) {
        bool found = false;
        for (int j = 0; j < g_nconns; j++) {
            if (conn_same(&g_prev_conns[i], &g_conns[j])) {
                g_conns[j].matched = true;
                /* carry over prev byte counters */
                g_conns[j].prev_rx = g_prev_conns[i].rx_bytes;
                g_conns[j].prev_tx = g_prev_conns[i].tx_bytes;
                found = true;
                break;
            }
        }
        if (!found) {
            log_push("close", &g_prev_conns[i]);
        }
    }

    /* find new connections */
    for (int i = 0; i < g_nconns; i++) {
        if (!g_conns[i].matched) {
            log_push("open", &g_conns[i]);
        }
    }
}

/* ── resolve hostnames for current connections ─────────────────── */

static void resolve_hostnames(void) {
    for (int i = 0; i < g_nconns; i++) {
        struct conn *c = &g_conns[i];
        if (addr_is_zero(c->remote_addr, c->family)) continue;

        const char *cached = dns_lookup(c->remote_addr, c->family);
        if (cached) {
            snprintf(c->hostname, HOST_LEN, "%s", cached);
        } else {
            dns_enqueue(c->remote_addr, c->family);
            /* use IP for now */
            snprintf(c->hostname, HOST_LEN, "%s", c->remote_str);
        }
    }
}

/* ── JSON output ───────────────────────────────────────────────── */

static void json_escape(const char *src, char *dst, size_t dstlen) {
    size_t j = 0;
    for (size_t i = 0; src[i] && j < dstlen - 2; i++) {
        if (src[i] == '"' || src[i] == '\\') {
            dst[j++] = '\\';
        }
        dst[j++] = src[i];
    }
    dst[j] = 0;
}

static char *build_json(void) {
    /* generous buffer */
    size_t bufsz = 65536 + g_nconns * 512;
    char *buf = malloc(bufsz);
    if (!buf) return NULL;

    int pos = 0;
    pos += snprintf(buf + pos, bufsz - pos,
        "{\"timestamp\":%llu,"
        "\"aggregate\":{\"rx_rate\":%llu,\"tx_rate\":%llu},"
        "\"connections\":[",
        (unsigned long long)now_ms(),
        (unsigned long long)g_agg_rx_rate,
        (unsigned long long)g_agg_tx_rate);

    for (int i = 0; i < g_nconns && pos < (int)bufsz - 512; i++) {
        struct conn *c = &g_conns[i];
        char esc_comm[COMM_LEN * 2], esc_host[HOST_LEN * 2], esc_ip[INET6_ADDRSTRLEN * 2];
        json_escape(c->comm, esc_comm, sizeof(esc_comm));
        json_escape(c->hostname, esc_host, sizeof(esc_host));
        json_escape(c->remote_str, esc_ip, sizeof(esc_ip));

        const char *state = "UNKNOWN";
        if (c->proto == IPPROTO_TCP && c->state >= 0 && c->state <= TCP_STATE_MAX)
            state = tcp_state_names[c->state];
        else if (c->proto == IPPROTO_UDP)
            state = "UDP";

        if (i > 0) buf[pos++] = ',';
        pos += snprintf(buf + pos, bufsz - pos,
            "{\"pid\":%d,\"comm\":\"%s\",\"proto\":\"%s\","
            "\"remote\":\"%s\",\"remote_ip\":\"%s\","
            "\"remote_port\":%u,\"state\":\"%s\","
            "\"rx_rate\":%llu,\"tx_rate\":%llu}",
            c->pid, esc_comm,
            c->proto == IPPROTO_TCP ? "tcp" : "udp",
            esc_host, esc_ip,
            c->remote_port, state,
            (unsigned long long)c->rx_rate,
            (unsigned long long)c->tx_rate);
    }

    pos += snprintf(buf + pos, bufsz - pos, "],\"log\":[");

    int log_start = (g_log_count < LOG_RING_SIZE) ? 0 : g_log_head;
    for (int i = 0; i < g_log_count && pos < (int)bufsz - 512; i++) {
        int idx = (log_start + i) % LOG_RING_SIZE;
        struct log_entry *e = &g_log[idx];
        char esc_comm[COMM_LEN * 2], esc_remote[sizeof(e->remote) * 2];
        json_escape(e->comm, esc_comm, sizeof(esc_comm));
        json_escape(e->remote, esc_remote, sizeof(esc_remote));

        if (i > 0) buf[pos++] = ',';
        pos += snprintf(buf + pos, bufsz - pos,
            "{\"ts\":%llu,\"event\":\"%s\",\"comm\":\"%s\","
            "\"remote\":\"%s\",\"proto\":\"%s\"}",
            (unsigned long long)e->ts_ms,
            e->event, esc_comm, esc_remote, e->proto);
    }

    pos += snprintf(buf + pos, bufsz - pos, "]}\n");
    return buf;
}

/* ── main collection tick ──────────────────────────────────────── */

static void collect(double elapsed_sec) {
    /* save previous connections */
    memcpy(g_prev_conns, g_conns, g_nconns * sizeof(struct conn));
    g_nprev = g_nconns;

    /* parse /proc/net */
    g_nconns = 0;
    g_nconns += parse_proc_net("/proc/net/tcp",  AF_INET,  IPPROTO_TCP, g_conns + g_nconns, MAX_CONNS - g_nconns);
    g_nconns += parse_proc_net("/proc/net/tcp6", AF_INET6, IPPROTO_TCP, g_conns + g_nconns, MAX_CONNS - g_nconns);
    g_nconns += parse_proc_net("/proc/net/udp",  AF_INET,  IPPROTO_UDP, g_conns + g_nconns, MAX_CONNS - g_nconns);
    g_nconns += parse_proc_net("/proc/net/udp6", AF_INET6, IPPROTO_UDP, g_conns + g_nconns, MAX_CONNS - g_nconns);

    /* map inodes to PIDs */
    map_inodes_to_pids(g_conns, g_nconns);

    /* diff and log events */
    diff_connections();

    /* per-connection byte counters via NETLINK */
    query_tcp_info(g_conns, g_nconns, elapsed_sec);

    /* interface bandwidth */
    parse_net_dev(elapsed_sec);

    /* resolve hostnames (async) */
    resolve_hostnames();
}

/* ── socket server ─────────────────────────────────────────────── */

static int setup_server(void) {
    const char *xdg = getenv("XDG_RUNTIME_DIR");
    if (!xdg) xdg = "/tmp";
    snprintf(g_sock_path, sizeof(g_sock_path), "%s/netmond.sock", xdg);

    unlink(g_sock_path);

    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0);
    if (fd < 0) { perror("socket"); return -1; }

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", g_sock_path);

    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("bind");
        close(fd);
        return -1;
    }

    if (listen(fd, SOCK_BACKLOG) < 0) {
        perror("listen");
        close(fd);
        return -1;
    }

    return fd;
}

static void serve_client(int srv_fd) {
    int client = accept(srv_fd, NULL, NULL);
    if (client < 0) return;

    char *json = build_json();
    if (json) {
        size_t len = strlen(json);
        size_t sent = 0;
        while (sent < len) {
            ssize_t n = write(client, json + sent, len - sent);
            if (n <= 0) break;
            sent += n;
        }
        free(json);
    }
    close(client);
}

/* ── main ──────────────────────────────────────────────────────── */

int main(int argc, char **argv) {
    (void)argc; (void)argv;

    signal(SIGINT, sighandler);
    signal(SIGTERM, sighandler);
    signal(SIGPIPE, SIG_IGN);

    fprintf(stderr, "netmond: starting\n");

    /* init DNS threads */
    for (int i = 0; i < DNS_THREADS; i++) {
        pthread_create(&g_dns_threads[i], NULL, dns_worker, NULL);
    }

    /* init NETLINK sock_diag */
    init_sock_diag();
    if (g_diag_available)
        fprintf(stderr, "netmond: SOCK_DIAG available (per-connection counters)\n");
    else
        fprintf(stderr, "netmond: SOCK_DIAG unavailable, using aggregate only\n");

    /* initial collection (sets up prev_rx/tx baselines) */
    parse_net_dev(0);
    collect(0);

    int srv_fd = setup_server();
    if (srv_fd < 0) return 1;
    fprintf(stderr, "netmond: listening on %s\n", g_sock_path);

    struct pollfd pfds[1];
    pfds[0].fd = srv_fd;
    pfds[0].events = POLLIN;

    uint64_t last_tick = mono_ms();

    while (g_running) {
        int timeout = TICK_MS;
        uint64_t now = mono_ms();
        int64_t remaining = TICK_MS - (int64_t)(now - last_tick);
        if (remaining < 0) remaining = 0;
        timeout = (int)remaining;

        int ret = poll(pfds, 1, timeout);
        if (ret > 0 && (pfds[0].revents & POLLIN)) {
            serve_client(srv_fd);
        }

        now = mono_ms();
        if (now - last_tick >= (uint64_t)TICK_MS) {
            double elapsed = (now - last_tick) / 1000.0;
            last_tick = now;
            collect(elapsed);
        }
    }

    fprintf(stderr, "netmond: shutting down\n");

    /* Don't join the DNS threads: one can sit in getnameinfo() until the
     * resolver times out (network/VPN going down at logout), which made
     * systemd wait 90s and SIGKILL us. They own nothing that needs cleanup,
     * so returning from main ends them with the process. */
    g_running = 0;

    /* cleanup */
    close(srv_fd);
    unlink(g_sock_path);
    if (g_diag_fd >= 0) close(g_diag_fd);

    /* free DNS queue */
    pthread_mutex_lock(&g_dns_mutex);
    while (g_dns_queue) {
        struct dns_request *r = g_dns_queue;
        g_dns_queue = r->next;
        free(r);
    }
    pthread_mutex_unlock(&g_dns_mutex);

    return 0;
}
