#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <time.h>
#include <signal.h>
#include <sys/socket.h>
#include <netdb.h>
#include <openssl/ssl.h>
#include <openssl/rand.h>
#include <openssl/evp.h>

#define WS_HOST "rpc.quai.network"
#define WS_PATH "/cyprus1"
#define WS_PORT "443"
#define BUF_SIZE (256 * 1024)

/* ============================================================
 *  Block history
 * ============================================================ */
#define HIST_CAP 1024

struct block_entry {
    unsigned long zone_num;
    char wo_hash[140];       /* woHeader.hash — unique block id */
    char wo_parent[140];     /* woHeader.parentHash — WO chain link */
    char zone_parent[140];   /* woBody.header.parentHash[1] — zone chain link */
    char coinbase[48];
    time_t ts;
    int is_canonical;        /* 1 if newHeads reported this hash as tip */
    int used;
};

static struct block_entry hist[HIST_CAP];
static int hist_n = 0;

static struct block_entry *hist_add(void)
{
    int idx = hist_n % HIST_CAP;
    memset(&hist[idx], 0, sizeof(hist[idx]));
    hist[idx].used = 1;
    hist_n++;
    return &hist[idx];
}

static struct block_entry *hist_by_wo_hash(const char *h)
{
    int cap = hist_n < HIST_CAP ? hist_n : HIST_CAP;
    for (int i = 0; i < cap; i++)
        if (hist[i].used && strcmp(hist[i].wo_hash, h) == 0)
            return &hist[i];
    return NULL;
}

/* find blocks at the same zone height with a different WO hash */
struct competing_list { struct block_entry *entries[16]; int n; };

static struct competing_list hist_competing_at(unsigned long zn, const char *exclude)
{
    struct competing_list cl = { .n = 0 };
    int cap = hist_n < HIST_CAP ? hist_n : HIST_CAP;
    for (int i = 0; i < cap && cl.n < 16; i++)
        if (hist[i].used && hist[i].zone_num == zn &&
            strcmp(hist[i].wo_hash, exclude) != 0)
            cl.entries[cl.n++] = &hist[i];
    return cl;
}

static int count_at_height(unsigned long zn)
{
    int cap = hist_n < HIST_CAP ? hist_n : HIST_CAP;
    int c = 0;
    for (int i = 0; i < cap; i++)
        if (hist[i].used && hist[i].zone_num == zn) c++;
    return c;
}

/* ============================================================
 *  Reorg depth via zone-level parent chain
 * ============================================================ */
static struct block_entry *find_by_zone_hash_approx(const char *zone_parent)
{
    /* zone_parent is woBody.header.parentHash[1].
       find a block whose wo_hash starts with zone_parent's value.
       actually in quai, woHeader.hash == the hash the zone parent references.
       so look up by wo_hash matching zone_parent. */
    return hist_by_wo_hash(zone_parent);
}

static int compute_reorg_depth(const char *new_zone_parent, const char *old_zone_parent)
{
    const char *np = new_zone_parent;
    const char *op = old_zone_parent;

    if (strcmp(np, op) == 0) return 1;

    for (int d = 2; d <= 20; d++) {
        struct block_entry *nb = find_by_zone_hash_approx(np);
        struct block_entry *ob = find_by_zone_hash_approx(op);
        if (!nb || !ob) return d;
        np = nb->zone_parent;
        op = ob->zone_parent;
        if (strcmp(np, op) == 0) return d;
    }
    return 20;
}

/* ============================================================
 *  Stats
 * ============================================================ */
#define MAX_MINERS 256

struct miner_stats {
    char coinbase[48];
    int total_blocks;
    int canonical_blocks;
    int uncle_blocks;
    int reorg_events;       /* times involved in a reorg (either side) */
};

static struct miner_stats miners[MAX_MINERS];
static int miner_count = 0;

static struct miner_stats *get_miner(const char *cb)
{
    for (int i = 0; i < miner_count; i++)
        if (strcmp(miners[i].coinbase, cb) == 0)
            return &miners[i];
    if (miner_count >= MAX_MINERS) return NULL;
    struct miner_stats *m = &miners[miner_count++];
    memset(m, 0, sizeof(*m));
    strncpy(m->coinbase, cb, 47);
    return m;
}

static int total_appended = 0;       /* unique blocks from newChainBlocks */
static int total_unique_canonical = 0; /* unique blocks that became tip */
static int total_tip_bounces = 0;    /* raw newHeads messages (including dupes) */
static int total_reorgs = 0;
static int depth_hist[21] = {0};

static int count_unique_heights(void)
{
    /* count distinct zone heights in history */
    unsigned long seen[1024]; int ns = 0;
    int cap = hist_n < HIST_CAP ? hist_n : HIST_CAP;
    for (int i = 0; i < cap; i++) {
        if (!hist[i].used) continue;
        int dup = 0;
        for (int j = 0; j < ns; j++) if (seen[j] == hist[i].zone_num) { dup=1; break; }
        if (!dup && ns < 1024) seen[ns++] = hist[i].zone_num;
    }
    return ns;
}

static void print_summary(void)
{
    int unique_heights = count_unique_heights();
    int total_unique_blocks = 0;
    {
        int cap = hist_n < HIST_CAP ? hist_n : HIST_CAP;
        for (int i = 0; i < cap; i++) if (hist[i].used) total_unique_blocks++;
    }

    printf("\n================== REORG ANALYSIS ==================\n");
    printf("Unique blocks seen (all sources):  %d\n", total_unique_blocks);
    printf("  from newChainBlocks:             %d\n", total_appended);
    printf("  first seen via newHeads:         %d\n", total_unique_blocks - total_appended);
    printf("Unique heights:                    %d\n", unique_heights);
    printf("Canonical (unique winners):        %d\n", total_unique_canonical);
    printf("Uncle/competing blocks:            %d\n", total_unique_blocks - total_unique_canonical);
    if (total_unique_blocks > 0)
        printf("Uncle rate:                        %.1f%%\n",
               100.0 * (total_unique_blocks - total_unique_canonical) / total_unique_blocks);
    printf("Tip bounces (raw newHeads):        %d\n", total_tip_bounces);
    printf("Reorg events (depth>=1):           %d\n", total_reorgs);

    printf("\nReorg depth distribution:\n");
    for (int d = 1; d <= 20; d++)
        if (depth_hist[d])
            printf("  %2d-block deep:  %d\n", d, depth_hist[d]);

    if (miner_count == 0) { printf("====================================================\n"); return; }

    /* sort by total_blocks desc */
    for (int i = 0; i < miner_count - 1; i++)
        for (int j = i + 1; j < miner_count; j++)
            if (miners[j].total_blocks > miners[i].total_blocks) {
                struct miner_stats tmp = miners[i];
                miners[i] = miners[j];
                miners[j] = tmp;
            }

    printf("\nMiner breakdown:\n");
    printf("  %-44s  %6s  %6s  %6s  %6s\n",
           "ADDRESS", "TOTAL", "CANON", "UNCLE", "REORGS");
    for (int i = 0; i < miner_count; i++) {
        struct miner_stats *m = &miners[i];
        printf("  %-44s  %6d  %6d  %6d  %6d\n",
               m->coinbase, m->total_blocks, m->canonical_blocks,
               m->uncle_blocks, m->reorg_events);
    }
    printf("====================================================\n");
}

/* ============================================================
 *  TLS / WebSocket
 * ============================================================ */
static void b64_encode(const unsigned char *in, int len, char *out)
{ EVP_EncodeBlock((unsigned char *)out, in, len); }

static SSL *tls_connect(SSL_CTX *ctx, int *out_fd)
{
    struct addrinfo hints = { .ai_family = AF_UNSPEC, .ai_socktype = SOCK_STREAM };
    struct addrinfo *res;
    if (getaddrinfo(WS_HOST, WS_PORT, &hints, &res)) {
        fprintf(stderr, "dns failed\n"); return NULL;
    }
    int fd = -1;
    for (struct addrinfo *rp = res; rp; rp = rp->ai_next) {
        fd = socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
        if (fd < 0) continue;
        if (connect(fd, rp->ai_addr, rp->ai_addrlen) == 0) break;
        close(fd); fd = -1;
    }
    freeaddrinfo(res);
    if (fd < 0) { fprintf(stderr, "tcp connect failed\n"); return NULL; }
    SSL *ssl = SSL_new(ctx);
    SSL_set_fd(ssl, fd);
    SSL_set_tlsext_host_name(ssl, WS_HOST);
    if (SSL_connect(ssl) != 1) {
        fprintf(stderr, "tls handshake failed\n");
        SSL_free(ssl); close(fd); return NULL;
    }
    *out_fd = fd;
    return ssl;
}

static int ws_handshake(SSL *ssl)
{
    unsigned char kr[16]; char kb[32];
    RAND_bytes(kr, 16); b64_encode(kr, 16, kb);
    char req[512];
    int n = snprintf(req, sizeof(req),
        "GET %s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\n"
        "Connection: Upgrade\r\nSec-WebSocket-Key: %s\r\n"
        "Sec-WebSocket-Version: 13\r\n\r\n", WS_PATH, WS_HOST, kb);
    SSL_write(ssl, req, n);
    char resp[2048]; int t = 0;
    while (t < (int)sizeof(resp) - 1) {
        int r = SSL_read(ssl, resp + t, 1); if (r <= 0) return -1;
        t += r; resp[t] = 0;
        if (strstr(resp, "\r\n\r\n")) break;
    }
    return strstr(resp, "101") ? 0 : -1;
}

static int ws_send(SSL *ssl, const char *msg)
{
    size_t len = strlen(msg);
    unsigned char fr[16384]; int off = 0;
    fr[off++] = 0x81;
    if (len < 126) { fr[off++] = 0x80 | (unsigned char)len; }
    else if (len < 65536) {
        fr[off++] = 0x80 | 126;
        fr[off++] = (len >> 8) & 0xFF; fr[off++] = len & 0xFF;
    } else {
        fr[off++] = 0x80 | 127;
        for (int i = 7; i >= 0; i--) fr[off++] = (len >> (8*i)) & 0xFF;
    }
    unsigned char m[4]; RAND_bytes(m, 4);
    memcpy(fr+off, m, 4); off += 4;
    for (size_t i = 0; i < len; i++) fr[off++] = msg[i] ^ m[i&3];
    return SSL_write(ssl, fr, off);
}

static int ws_read(SSL *ssl, char *out, int out_sz)
{
    unsigned char hdr[2];
    if (SSL_read(ssl, hdr, 2) != 2) return -1;
    int op = hdr[0] & 0x0F;
    size_t plen = hdr[1] & 0x7F;
    if (plen == 126) {
        unsigned char e[2]; if (SSL_read(ssl,e,2)!=2) return -1;
        plen = (e[0]<<8)|e[1];
    } else if (plen == 127) {
        unsigned char e[8]; if (SSL_read(ssl,e,8)!=8) return -1;
        plen = 0; for (int i=0;i<8;i++) plen=(plen<<8)|e[i];
    }
    if ((int)plen >= out_sz) {
        /* drain oversized frame */
        char tmp[4096]; size_t left = plen;
        while (left > 0) {
            int r = SSL_read(ssl, tmp, left < sizeof(tmp) ? left : sizeof(tmp));
            if (r <= 0) return -1;
            left -= r;
        }
        return 0; /* skip */
    }
    int got = 0;
    while (got < (int)plen) {
        int r = SSL_read(ssl, out+got, (int)plen-got);
        if (r <= 0) return -1;
        got += r;
    }
    out[got] = 0;
    if (op == 0x9) {
        unsigned char p[256]; p[0]=0x8A; p[1]=0x80|(unsigned char)plen;
        unsigned char mk[4]; RAND_bytes(mk,4); memcpy(p+2,mk,4);
        for (int i=0;i<got;i++) p[6+i]=out[i]^mk[i&3];
        SSL_write(ssl, p, 6+got); return 0;
    }
    if (op == 0x8) return -1;
    return got;
}

/* ============================================================
 *  JSON helpers
 * ============================================================ */

/* extract "key":"value" → value (first occurrence after `start`) */
static const char *jstr(const char *start, const char *key, char *buf, int sz)
{
    char nd[128]; snprintf(nd, sizeof(nd), "\"%s\":\"", key);
    const char *p = strstr(start, nd); if (!p) return NULL;
    p += strlen(nd); int i = 0;
    while (*p && *p != '"' && i < sz-1) buf[i++] = *p++;
    buf[i] = 0; return buf;
}

/* extract second element from "key":["...", "TARGET"] */
static const char *jstr_arr1(const char *start, const char *key, char *buf, int sz)
{
    char nd[128]; snprintf(nd, sizeof(nd), "\"%s\":[\"", key);
    const char *p = strstr(start, nd); if (!p) return NULL;
    /* skip first element: find closing quote, then comma, then opening quote */
    p += strlen(nd);
    p = strchr(p, '"'); if (!p) return NULL; p++; /* end of first elem */
    p = strchr(p, '"'); if (!p) return NULL; p++; /* start of second elem */
    int i = 0;
    while (*p && *p != '"' && i < sz-1) buf[i++] = *p++;
    buf[i] = 0; return buf;
}

/* ============================================================ */
static volatile int running = 1;
static void on_sig(int s) { (void)s; running = 0; }

int main(void)
{
    setbuf(stdout, NULL);
    signal(SIGINT, on_sig);
    signal(SIGTERM, on_sig);

    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    SSL_CTX_set_default_verify_paths(ctx);
    int fd; SSL *ssl = tls_connect(ctx, &fd);
    if (!ssl) return 1;
    printf("-- connected to %s --\n", WS_HOST);
    if (ws_handshake(ssl) < 0) return 1;
    printf("-- websocket ok --\n");

    /* subscribe to both feeds */
    ws_send(ssl, "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"quai_subscribe\",\"params\":[\"newChainBlocks\"]}");
    ws_send(ssl, "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"quai_subscribe\",\"params\":[\"newHeads\"]}");
    printf(">>> subscribed to newChainBlocks + newHeads\n");
    printf(">>> Ctrl+C for summary\n\n");

    /* read subscription IDs */
    char chain_sub_id[64] = {0};
    char heads_sub_id[64] = {0};

    char *buf = malloc(BUF_SIZE);
    if (!buf) { perror("malloc"); return 1; }

    unsigned long tip_height = 0;
    unsigned long first_block = 0;
    unsigned long last_block = 0;

    while (running) {
        int n = ws_read(ssl, buf, BUF_SIZE);
        if (n < 0) break;
        if (n == 0) continue;

        /* capture subscription IDs from ack messages */
        if (strstr(buf, "\"id\":1") && strstr(buf, "\"result\":\"")) {
            jstr(buf, "result", chain_sub_id, sizeof(chain_sub_id));
            printf("  chainBlocks sub: %s\n", chain_sub_id);
            continue;
        }
        if (strstr(buf, "\"id\":2") && strstr(buf, "\"result\":\"")) {
            jstr(buf, "result", heads_sub_id, sizeof(heads_sub_id));
            printf("  newHeads sub:    %s\n\n", heads_sub_id);
            continue;
        }

        /* determine which subscription this is */
        char msg_sub[64] = {0};
        jstr(buf, "subscription", msg_sub, sizeof(msg_sub));

        int is_chain = (chain_sub_id[0] && strcmp(msg_sub, chain_sub_id) == 0);
        int is_heads = (heads_sub_id[0] && strcmp(msg_sub, heads_sub_id) == 0);

        if (!is_chain && !is_heads) continue;

        /* parse woHeader fields */
        char *wo = strstr(buf, "\"woHeader\"");
        if (!wo) continue;

        char wo_hash[140]={0}, wo_parent[140]={0}, coinbase[48]={0};
        jstr(wo, "hash", wo_hash, sizeof(wo_hash));
        jstr(wo, "parentHash", wo_parent, sizeof(wo_parent));
        jstr(wo, "primaryCoinbase", coinbase, sizeof(coinbase));

        /* zone number: woBody.header.number[1] */
        char *body = strstr(buf, "\"woBody\"");
        char zone_num_str[32]={0}, zone_parent[140]={0};
        if (body) {
            char *hdr = strstr(body, "\"header\"");
            if (hdr) {
                jstr_arr1(hdr, "number", zone_num_str, sizeof(zone_num_str));
                jstr_arr1(hdr, "parentHash", zone_parent, sizeof(zone_parent));
            }
        }
        /* fallback: woHeader.number for newHeads (single value) */
        if (!zone_num_str[0]) jstr(wo, "number", zone_num_str, sizeof(zone_num_str));
        if (!zone_parent[0]) strncpy(zone_parent, wo_parent, 139);

        if (!zone_num_str[0] || !wo_hash[0]) continue;

        unsigned long zn = strtoul(zone_num_str + 2, NULL, 16);

        if (first_block == 0 || zn < first_block) first_block = zn;
        if (zn > last_block) last_block = zn;

        /* timestamp */
        char ts[16]; time_t now = time(NULL);
        struct tm *tm = localtime(&now);
        snprintf(ts, sizeof(ts), "%02d:%02d:%02d", tm->tm_hour, tm->tm_min, tm->tm_sec);

        if (is_heads) {
            total_tip_bounces++;

            /* find or create this block in history */
            struct block_entry *b = hist_by_wo_hash(wo_hash);
            if (!b) {
                /* block arrived via newHeads before newChainBlocks — register it */
                b = hist_add();
                b->zone_num = zn;
                strncpy(b->wo_hash, wo_hash, 139);
                strncpy(b->wo_parent, wo_parent, 139);
                strncpy(b->zone_parent, zone_parent, 139);
                strncpy(b->coinbase, coinbase, 47);
                b->ts = time(NULL);
                struct miner_stats *m = get_miner(coinbase);
                if (m) m->total_blocks++;
            }

            /* only count as canonical once per unique block */
            if (!b->is_canonical) {
                b->is_canonical = 1;
                total_unique_canonical++;
                struct miner_stats *m = get_miner(b->coinbase);
                if (m) m->canonical_blocks++;
            }

            if (zn > tip_height) tip_height = zn;

            printf("%s  [TIP]   block %-8lu  miner=%-44s  competitors=%d\n",
                   ts, zn, coinbase, count_at_height(zn));
            continue;
        }

        /* --- newChainBlocks: record and analyze --- */
        total_appended++;
        struct miner_stats *ms = get_miner(coinbase);
        if (ms) ms->total_blocks++;

        struct competing_list cl = hist_competing_at(zn, wo_hash);

        if (cl.n > 0) {
            /* we already have block(s) at this height — this is a competing block */
            struct block_entry *first = cl.entries[0];
            int depth = compute_reorg_depth(zone_parent, first->zone_parent);
            if (depth > 20) depth = 20;

            /* only count as reorg event if this is the 2nd block (not 3rd, 4th...) */
            if (cl.n == 1) {
                depth_hist[depth]++;
                total_reorgs++;
            }

            if (ms) ms->reorg_events++;

            printf("%s  [FORK]  block %-8lu  depth=%d  miner=%-44s  (block #%d at this height)\n",
                   ts, zn, depth, coinbase, cl.n + 1);

            if (depth == 1)
                printf("                          same zone parent (uncle race)\n");
            else {
                printf("                          fork chain:\n");
                const char *np = zone_parent;
                const char *op = first->zone_parent;
                for (int d = 1; d < depth && d < 10; d++) {
                    struct block_entry *nb = find_by_zone_hash_approx(np);
                    struct block_entry *ob = find_by_zone_hash_approx(op);
                    if (nb) printf("                            new@%-8lu miner=%s\n",
                                   nb->zone_num, nb->coinbase);
                    if (ob) printf("                            old@%-8lu miner=%s\n",
                                   ob->zone_num, ob->coinbase);
                    if (!nb || !ob) { printf("                            (history limit)\n"); break; }
                    np = nb->zone_parent;
                    op = ob->zone_parent;
                }
            }

            if (strcmp(coinbase, first->coinbase) == 0)
                printf("                          !!! SAME MINER on both sides !!!\n");
            printf("                          competitors:\n");
            for (int i = 0; i < cl.n; i++)
                printf("                            %s  miner=%s\n",
                       cl.entries[i]->wo_hash, cl.entries[i]->coinbase);
            printf("\n");
        } else {
            printf("%s  [APPEND] block %-8lu  miner=%-44s\n", ts, zn, coinbase);
        }

        /* store in history */
        struct block_entry *b = hist_add();
        b->zone_num = zn;
        strncpy(b->wo_hash, wo_hash, 139);
        strncpy(b->wo_parent, wo_parent, 139);
        strncpy(b->zone_parent, zone_parent, 139);
        strncpy(b->coinbase, coinbase, 47);
        b->ts = time(NULL);
    }

    print_summary();

    /* ============================================================
     *  Retrospective analysis: fetch canonical blocks via HTTPS POST
     *  (separate connection — avoids websocket frame size limits)
     * ============================================================ */
    SSL_shutdown(ssl); SSL_free(ssl); close(fd);

    if (first_block > 0 && last_block >= first_block) {
        unsigned long range = last_block - first_block + 1;
        printf("\n============ RETROSPECTIVE ANALYSIS ============\n");
        printf("Fetching canonical blocks %lu..%lu (%lu blocks) via RPC...\n\n",
               first_block, last_block, range);

        /* open plain HTTPS connection for RPC */
        int rpc_fd;
        SSL *rpc_ssl = tls_connect(ctx, &rpc_fd);
        if (!rpc_ssl) { printf("(failed to connect for retro)\n"); goto done_retro; }

        /* large buffer for full block responses */
        #define RETRO_BUF (2 * 1024 * 1024)
        char *rbuf = malloc(RETRO_BUF);
        if (!rbuf) { printf("(malloc failed)\n"); goto done_retro; }

        struct { char cb[48]; int canon; int uncles; } retro[MAX_MINERS];
        int retro_n = 0;
        int retro_total_uncles = 0;
        int retro_blocks_with_uncles = 0;
        int retro_same_miner_uncles = 0;

        #define RETRO_MINER(addr) ({ \
            int _idx = -1; \
            for (int _i = 0; _i < retro_n; _i++) \
                if (strcmp(retro[_i].cb, (addr)) == 0) { _idx = _i; break; } \
            if (_idx < 0 && retro_n < MAX_MINERS) { \
                _idx = retro_n++; \
                memset(&retro[_idx], 0, sizeof(retro[0])); \
                strncpy(retro[_idx].cb, (addr), 47); \
            } \
            _idx; \
        })

        for (unsigned long bn = first_block; bn <= last_block; bn++) {
            /* build JSON-RPC body */
            char body[256];
            int blen = snprintf(body, sizeof(body),
                "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"quai_getBlockByNumber\","
                "\"params\":[\"0x%lx\",true]}", bn);

            /* send HTTP POST */
            char hdr[512];
            int hlen = snprintf(hdr, sizeof(hdr),
                "POST %s HTTP/1.1\r\nHost: %s\r\n"
                "Content-Type: application/json\r\n"
                "Content-Length: %d\r\nConnection: keep-alive\r\n\r\n",
                WS_PATH, WS_HOST, blen);
            SSL_write(rpc_ssl, hdr, hlen);
            SSL_write(rpc_ssl, body, blen);

            /* read HTTP response headers */
            char resp_hdr[2048];
            int rh = 0;
            while (rh < (int)sizeof(resp_hdr) - 1) {
                int r = SSL_read(rpc_ssl, resp_hdr + rh, 1);
                if (r <= 0) goto done_retro_conn;
                rh++; resp_hdr[rh] = 0;
                if (strstr(resp_hdr, "\r\n\r\n")) break;
            }

            /* read body — handle chunked transfer encoding */
            int is_chunked = (strstr(resp_hdr, "chunked") != NULL);
            int content_len = 0;
            if (!is_chunked) {
                char *clh = strstr(resp_hdr, "Content-Length:");
                if (!clh) clh = strstr(resp_hdr, "content-length:");
                if (clh) content_len = atoi(clh + 15);
            }

            int got = 0;
            if (is_chunked) {
                /* chunked: read size\r\n data\r\n ... 0\r\n */
                for (;;) {
                    /* read chunk size line */
                    char szline[32]; int si = 0;
                    while (si < (int)sizeof(szline) - 1) {
                        int r = SSL_read(rpc_ssl, szline + si, 1);
                        if (r <= 0) goto done_retro_conn;
                        si++;
                        if (si >= 2 && szline[si-2] == '\r' && szline[si-1] == '\n') break;
                    }
                    szline[si] = 0;
                    long chunk_sz = strtol(szline, NULL, 16);
                    if (chunk_sz <= 0) {
                        /* read trailing \r\n */
                        char trail[2]; SSL_read(rpc_ssl, trail, 2);
                        break;
                    }
                    if (got + (int)chunk_sz >= RETRO_BUF) {
                        /* too big — drain and skip */
                        char tmp[4096]; long left = chunk_sz;
                        while (left > 0) {
                            int r = SSL_read(rpc_ssl, tmp, left < (long)sizeof(tmp) ? (int)left : (int)sizeof(tmp));
                            if (r <= 0) goto done_retro_conn;
                            left -= r;
                        }
                        char trail[2]; SSL_read(rpc_ssl, trail, 2);
                        got = 0; /* mark as invalid */
                        /* drain remaining chunks */
                        continue;
                    }
                    /* read chunk data */
                    int cread = 0;
                    while (cread < (int)chunk_sz) {
                        int r = SSL_read(rpc_ssl, rbuf + got + cread, (int)chunk_sz - cread);
                        if (r <= 0) goto done_retro_conn;
                        cread += r;
                    }
                    got += (int)chunk_sz;
                    /* read trailing \r\n after chunk data */
                    char trail[2]; SSL_read(rpc_ssl, trail, 2);
                }
            } else if (content_len > 0 && content_len < RETRO_BUF) {
                while (got < content_len) {
                    int r = SSL_read(rpc_ssl, rbuf + got, content_len - got);
                    if (r <= 0) goto done_retro_conn;
                    got += r;
                }
            }
            if (got <= 0) continue;
            rbuf[got] = 0;

            /* parse canonical block miner - search for first primaryCoinbase */
            char block_miner[48] = {0};

            /* in RPC response, uncles come before workshares in the JSON.
               the first primaryCoinbase before "uncles" is likely from outboundEtxs.
               use the outboundEtxs coinbase tx "from" field, or find it after "woHeader" */
            char *wo = strstr(rbuf, "\"woHeader\"");
            /* RPC getBlockByNumber woHeader may not have primaryCoinbase,
               so search for it anywhere — the first occurrence is the block's */
            char *first_cb = strstr(rbuf, "\"primaryCoinbase\":\"");
            if (first_cb) {
                first_cb += strlen("\"primaryCoinbase\":\"");
                int k = 0;
                while (*first_cb && *first_cb != '"' && k < 47)
                    block_miner[k++] = *first_cb++;
                block_miner[k] = 0;
            }
            /* if woHeader has it, prefer that */
            if (wo) {
                char wm[48] = {0};
                if (jstr(wo, "primaryCoinbase", wm, sizeof(wm)))
                    strncpy(block_miner, wm, 47);
            }

            if (!block_miner[0]) continue;

            int mi = RETRO_MINER(block_miner);
            if (mi >= 0) retro[mi].canon++;

            /* parse uncles: top-level "uncles":[...] */
            char *uncles_start = strstr(rbuf, "\"uncles\":[");
            if (!uncles_start) continue;
            uncles_start += strlen("\"uncles\":[");
            while (*uncles_start == ' ' || *uncles_start == '\n') uncles_start++;
            if (*uncles_start == ']') continue;

            /* find end of uncles array */
            char *end_uncles = uncles_start;
            int bdepth = 1;
            for (; *end_uncles && bdepth > 0; end_uncles++) {
                if (*end_uncles == '[') bdepth++;
                else if (*end_uncles == ']') bdepth--;
            }

            int uncle_count = 0;
            char *scan = uncles_start;
            retro_blocks_with_uncles++;

            while (scan < end_uncles) {
                char *ucb = strstr(scan, "\"primaryCoinbase\":\"");
                if (!ucb || ucb >= end_uncles) break;
                ucb += strlen("\"primaryCoinbase\":\"");
                char uncle_miner[48] = {0};
                int k = 0;
                while (*ucb && *ucb != '"' && k < 47) uncle_miner[k++] = *ucb++;
                uncle_miner[k] = 0;

                uncle_count++;
                retro_total_uncles++;
                int ui = RETRO_MINER(uncle_miner);
                if (ui >= 0) retro[ui].uncles++;
                if (strcmp(uncle_miner, block_miner) == 0)
                    retro_same_miner_uncles++;
                scan = ucb;
            }

            if (uncle_count > 0) {
                printf("  block %-8lu  miner=%-44s  uncles=%d [", bn, block_miner, uncle_count);
                scan = uncles_start;
                int first_print = 1;
                while (scan < end_uncles) {
                    char *ucb = strstr(scan, "\"primaryCoinbase\":\"");
                    if (!ucb || ucb >= end_uncles) break;
                    ucb += strlen("\"primaryCoinbase\":\"");
                    char um[48]={0}; int k=0;
                    while (*ucb && *ucb!='"' && k<47) um[k++]=*ucb++;
                    um[k]=0;
                    if (!first_print) printf(", ");
                    printf("%s", um);
                    if (strcmp(um, block_miner)==0) printf("(SELF!)");
                    first_print = 0;
                    scan = ucb;
                }
                printf("]\n");
            }
        }

done_retro_conn:
        SSL_shutdown(rpc_ssl); SSL_free(rpc_ssl); close(rpc_fd);
        free(rbuf);

        printf("\n--- Retrospective Summary ---\n");
        printf("Block range:               %lu - %lu (%lu blocks)\n",
               first_block, last_block, range);
        printf("Blocks with uncles:        %d\n", retro_blocks_with_uncles);
        printf("Total uncles:              %d\n", retro_total_uncles);
        if (range > 0)
            printf("Uncle rate:                %.1f uncles per block\n",
                   1.0 * retro_total_uncles / range);
        printf("Self-uncles (same miner):  %d\n", retro_same_miner_uncles);

        /* sort retro by canon desc */
        for (int i = 0; i < retro_n - 1; i++)
            for (int j = i + 1; j < retro_n; j++)
                if (retro[j].canon > retro[i].canon) {
                    typeof(retro[0]) tmp = retro[i];
                    retro[i] = retro[j]; retro[j] = tmp;
                }

        printf("\n  %-44s  %6s  %6s  %6s\n", "ADDRESS", "CANON", "UNCLE", "TOTAL");
        for (int i = 0; i < retro_n; i++)
            printf("  %-44s  %6d  %6d  %6d\n",
                   retro[i].cb, retro[i].canon, retro[i].uncles,
                   retro[i].canon + retro[i].uncles);
        printf("================================================\n");
    }

done_retro:
    free(buf);
    SSL_CTX_free(ctx);
    return 0;
}
