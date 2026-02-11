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
 *  Workshare tracking
 * ============================================================ */
#define WS_CAP 16384

struct ws_entry {
    char hash[140];
    char coinbase[48];
    unsigned long height;       /* block height this workshare is for */
    time_t seen_at;
    int included;               /* 1 if found in a canonical block */
    unsigned long included_in;  /* block number it was included in */
    int pow_id;                 /* PoW algorithm ID from auxpow */
    int used;
};

static struct ws_entry ws_pool[WS_CAP];
static int ws_n = 0;

static struct ws_entry *ws_add(void)
{
    int idx = ws_n % WS_CAP;
    memset(&ws_pool[idx], 0, sizeof(ws_pool[idx]));
    ws_pool[idx].used = 1;
    ws_n++;
    return &ws_pool[idx];
}

static struct ws_entry *ws_by_hash(const char *h)
{
    int cap = ws_n < WS_CAP ? ws_n : WS_CAP;
    for (int i = 0; i < cap; i++)
        if (ws_pool[i].used && strcmp(ws_pool[i].hash, h) == 0)
            return &ws_pool[i];
    return NULL;
}

/* ============================================================
 *  Stats
 * ============================================================ */
#define MAX_MINERS 256

struct miner_ws_stats {
    char coinbase[48];
    int ws_seen;            /* workshares seen via subscription */
    int ws_included;        /* of those, how many were included in blocks */
    int canon_blocks;       /* canonical blocks mined (from retro) */
    int ws_in_blocks;       /* total workshares in their blocks (from retro) */
};

static struct miner_ws_stats miners[MAX_MINERS];
static int miner_count = 0;

/* per-powId stats */
#define MAX_POW_IDS 16
struct pow_stats {
    int pow_id;
    int seen;
    int included;
    int used;
};
static struct pow_stats pow_tbl[MAX_POW_IDS];
static int pow_count = 0;

static struct pow_stats *get_pow(int pid)
{
    for (int i = 0; i < pow_count; i++)
        if (pow_tbl[i].used && pow_tbl[i].pow_id == pid)
            return &pow_tbl[i];
    if (pow_count >= MAX_POW_IDS) return NULL;
    struct pow_stats *p = &pow_tbl[pow_count++];
    memset(p, 0, sizeof(*p));
    p->pow_id = pid;
    p->used = 1;
    return p;
}

static struct miner_ws_stats *get_miner(const char *cb)
{
    for (int i = 0; i < miner_count; i++)
        if (strcmp(miners[i].coinbase, cb) == 0)
            return &miners[i];
    if (miner_count >= MAX_MINERS) return NULL;
    struct miner_ws_stats *m = &miners[miner_count++];
    memset(m, 0, sizeof(*m));
    strncpy(m->coinbase, cb, 47);
    return m;
}

static int total_ws_seen = 0;
static int total_tips = 0;
static unsigned long first_block = 0;
static unsigned long last_block = 0;
static unsigned long first_ws_height = 0;   /* prime-level height from subscription */
static unsigned long last_ws_height = 0;

/* ============================================================
 *  TLS / WebSocket (same as quai_heads.c)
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
        char tmp[4096]; size_t left = plen;
        while (left > 0) {
            int r = SSL_read(ssl, tmp, left < sizeof(tmp) ? left : sizeof(tmp));
            if (r <= 0) return -1;
            left -= r;
        }
        return 0;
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
static const char *jstr(const char *start, const char *key, char *buf, int sz)
{
    char nd[128]; snprintf(nd, sizeof(nd), "\"%s\":\"", key);
    const char *p = strstr(start, nd); if (!p) return NULL;
    p += strlen(nd); int i = 0;
    while (*p && *p != '"' && i < sz-1) buf[i++] = *p++;
    buf[i] = 0; return buf;
}

/* extract integer value: "key":123 or "key":"0x1b" */
static int jint(const char *start, const char *key)
{
    char nd[128]; snprintf(nd, sizeof(nd), "\"%s\":", key);
    const char *p = strstr(start, nd); if (!p) return -1;
    p += strlen(nd);
    while (*p == ' ') p++;
    if (*p == '"') {
        p++;
        return (int)strtol(p, NULL, 0);  /* handles 0x prefix */
    }
    return (int)strtol(p, NULL, 0);
}

/* extract second element from "key":["...", "TARGET"] */
static const char *jstr_arr1(const char *start, const char *key, char *buf, int sz)
{
    char nd[128]; snprintf(nd, sizeof(nd), "\"%s\":[\"", key);
    const char *p = strstr(start, nd); if (!p) return NULL;
    p += strlen(nd);
    p = strchr(p, '"'); if (!p) return NULL; p++;
    p = strchr(p, '"'); if (!p) return NULL; p++;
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

    /* subscribe to workshares and new heads (V2 includes auxpow with powId) */
    ws_send(ssl, "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"quai_subscribe\",\"params\":[\"newWorksharesV2\"]}");
    ws_send(ssl, "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"quai_subscribe\",\"params\":[\"newHeadsV2\"]}");
    printf(">>> subscribed to newWorksharesV2 + newHeadsV2\n");
    printf(">>> Ctrl+C for summary\n\n");

    char ws_sub_id[64] = {0};
    char heads_sub_id[64] = {0};

    char *buf = malloc(BUF_SIZE);
    if (!buf) { perror("malloc"); return 1; }

    while (running) {
        int n = ws_read(ssl, buf, BUF_SIZE);
        if (n < 0) break;
        if (n == 0) continue;

        /* capture subscription IDs */
        if (strstr(buf, "\"id\":1") && strstr(buf, "\"result\":\"")) {
            jstr(buf, "result", ws_sub_id, sizeof(ws_sub_id));
            printf("  workshares sub:  %s\n", ws_sub_id);
            continue;
        }
        if (strstr(buf, "\"id\":2") && strstr(buf, "\"result\":\"")) {
            jstr(buf, "result", heads_sub_id, sizeof(heads_sub_id));
            printf("  newHeads sub:    %s\n\n", heads_sub_id);
            continue;
        }

        char msg_sub[64] = {0};
        jstr(buf, "subscription", msg_sub, sizeof(msg_sub));

        int is_ws = (ws_sub_id[0] && strcmp(msg_sub, ws_sub_id) == 0);
        int is_heads = (heads_sub_id[0] && strcmp(msg_sub, heads_sub_id) == 0);
        if (!is_ws && !is_heads) continue;

        if (is_heads) {
            /* newHeads: track tip height */
            char *wo = strstr(buf, "\"woHeader\"");
            if (!wo) continue;
            char coinbase[48] = {0};
            jstr(wo, "primaryCoinbase", coinbase, sizeof(coinbase));

            /* get zone height */
            char zone_num_str[32] = {0};
            char *body_p = strstr(buf, "\"woBody\"");
            if (body_p) {
                char *hdr = strstr(body_p, "\"header\"");
                if (hdr) jstr_arr1(hdr, "number", zone_num_str, sizeof(zone_num_str));
            }
            if (!zone_num_str[0]) jstr(wo, "number", zone_num_str, sizeof(zone_num_str));
            if (!zone_num_str[0]) continue;

            unsigned long zn = strtoul(zone_num_str + 2, NULL, 16);
            if (first_block == 0 || zn < first_block) first_block = zn;
            if (zn > last_block) last_block = zn;
            total_tips++;

            char ts[16]; time_t now = time(NULL);
            struct tm *tm = localtime(&now);
            snprintf(ts, sizeof(ts), "%02d:%02d:%02d", tm->tm_hour, tm->tm_min, tm->tm_sec);
            printf("%s  [TIP]  block %-8lu  miner=%-44s  ws_seen=%d\n",
                   ts, zn, coinbase, total_ws_seen);
            continue;
        }

        /* --- newWorksharesV2 --- */
        /* format may be nested (woHeader/woBody) or flat — handle both */
        char ws_hash[140] = {0}, ws_coinbase[48] = {0}, ws_num_str[32] = {0};

        /* try nested format first (woHeader) */
        char *wo = strstr(buf, "\"woHeader\"");
        if (wo) {
            jstr(wo, "hash", ws_hash, sizeof(ws_hash));
            jstr(wo, "primaryCoinbase", ws_coinbase, sizeof(ws_coinbase));
            /* height from woBody.header.number[1] */
            char *body_p = strstr(buf, "\"woBody\"");
            if (body_p) {
                char *hdr = strstr(body_p, "\"header\"");
                if (hdr) jstr_arr1(hdr, "number", ws_num_str, sizeof(ws_num_str));
            }
            if (!ws_num_str[0]) jstr(wo, "number", ws_num_str, sizeof(ws_num_str));
        }

        /* try flat format (direct fields in "result") */
        if (!ws_hash[0]) {
            char *res = strstr(buf, "\"result\"");
            if (res) {
                jstr(res, "hash", ws_hash, sizeof(ws_hash));
                jstr(res, "primaryCoinbase", ws_coinbase, sizeof(ws_coinbase));
                jstr(res, "number", ws_num_str, sizeof(ws_num_str));
            }
        }

        if (!ws_hash[0] || !ws_coinbase[0]) continue;

        /* extract powId from auxpow */
        int ws_pow_id = -1;
        {
            char *auxpow = strstr(buf, "\"auxpow\"");
            if (auxpow) ws_pow_id = jint(auxpow, "powId");
        }

        unsigned long ws_height = 0;
        if (ws_num_str[0])
            ws_height = strtoul(ws_num_str + 2, NULL, 16);

        /* track prime-level workshare height range */
        if (ws_height > 0) {
            if (first_ws_height == 0 || ws_height < first_ws_height)
                first_ws_height = ws_height;
            if (ws_height > last_ws_height)
                last_ws_height = ws_height;
        }

        /* deduplicate */
        if (ws_by_hash(ws_hash)) continue;

        struct ws_entry *e = ws_add();
        strncpy(e->hash, ws_hash, 139);
        strncpy(e->coinbase, ws_coinbase, 47);
        e->height = ws_height;
        e->pow_id = ws_pow_id;
        e->seen_at = time(NULL);
        total_ws_seen++;

        struct miner_ws_stats *m = get_miner(ws_coinbase);
        if (m) m->ws_seen++;

        if (total_ws_seen % 10 == 0) {
            char ts[16]; time_t now = time(NULL);
            struct tm *tm = localtime(&now);
            snprintf(ts, sizeof(ts), "%02d:%02d:%02d", tm->tm_hour, tm->tm_min, tm->tm_sec);
            printf("%s  [WS]   %d workshares seen so far (latest height=%lu pow=%d miner=%s)\n",
                   ts, total_ws_seen, ws_height, ws_pow_id, ws_coinbase);
        }
    }

    /* ============================================================
     *  Live summary
     * ============================================================ */
    printf("\n================== LIVE SUMMARY ==================\n");
    printf("Total workshares seen:       %d\n", total_ws_seen);
    printf("Tip updates:                 %d\n", total_tips);
    printf("Block range:                 %lu - %lu\n", first_block, last_block);
    if (total_tips > 0)
        printf("Workshares per tip:          %.1f\n", 1.0 * total_ws_seen / total_tips);

    printf("\nPer-miner workshare counts (from subscription):\n");
    printf("  %-44s  %6s\n", "ADDRESS", "WS");
    for (int i = 0; i < miner_count; i++)
        if (miners[i].ws_seen > 0)
            printf("  %-44s  %6d\n", miners[i].coinbase, miners[i].ws_seen);
    printf("====================================================\n");

    /* ============================================================
     *  Retrospective: fetch canonical blocks and analyze workshares
     * ============================================================ */
    SSL_shutdown(ssl); SSL_free(ssl); close(fd);

    /* declare all retro variables before any goto */
    unsigned long fetch_end = 0;
    int rpc_fd = -1;
    SSL *rpc_ssl = NULL;
    #define RETRO_BUF (2 * 1024 * 1024)
    char *rbuf = NULL;
    int retro_total_ws_in_blocks = 0;
    int retro_blocks_with_ws = 0;
    int retro_matched = 0;
    int retro_unseen = 0;
    int retro_blocks = 0;

    if (first_ws_height == 0 || last_ws_height < first_ws_height) goto done;

    /* Use prime-level workshare heights as block numbers for fetching.
       The subscription broadcasts prime-level workshares (height ~6M),
       and quai_getBlockByNumber with those numbers returns blocks
       containing prime-level workshares. Extend by 5 to catch late ones. */
    fetch_end = last_ws_height + 5;
    printf("\n============ RETROSPECTIVE ANALYSIS ============\n");
    printf("Zone tip range:   %lu - %lu\n", first_block, last_block);
    printf("Workshare range:  %lu - %lu (+5 extra)\n", first_ws_height, fetch_end);
    printf("Fetching %lu blocks via quai_getBlockByNumber...\n\n",
           fetch_end - first_ws_height + 1);

    rpc_ssl = tls_connect(ctx, &rpc_fd);
    if (!rpc_ssl) { printf("(failed to connect for retro)\n"); goto done; }

    rbuf = malloc(RETRO_BUF);
    if (!rbuf) { printf("(malloc failed)\n"); goto done_rpc; }

    for (unsigned long bn = first_ws_height; bn <= fetch_end; bn++) {
        char body[256];
        int blen = snprintf(body, sizeof(body),
            "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"quai_getBlockByNumber\","
            "\"params\":[\"0x%lx\",true]}", bn);

        char hdr_buf[512];
        int hlen = snprintf(hdr_buf, sizeof(hdr_buf),
            "POST %s HTTP/1.1\r\nHost: %s\r\n"
            "Content-Type: application/json\r\n"
            "Content-Length: %d\r\nConnection: keep-alive\r\n\r\n",
            WS_PATH, WS_HOST, blen);
        SSL_write(rpc_ssl, hdr_buf, hlen);
        SSL_write(rpc_ssl, body, blen);

        /* read HTTP response headers */
        char resp_hdr[2048];
        int rh = 0;
        while (rh < (int)sizeof(resp_hdr) - 1) {
            int r = SSL_read(rpc_ssl, resp_hdr + rh, 1);
            if (r <= 0) goto done_retro;
            rh++; resp_hdr[rh] = 0;
            if (strstr(resp_hdr, "\r\n\r\n")) break;
        }

        /* handle chunked transfer encoding */
        int is_chunked = (strstr(resp_hdr, "chunked") != NULL);
        int content_len = 0;
        if (!is_chunked) {
            char *clh = strstr(resp_hdr, "Content-Length:");
            if (!clh) clh = strstr(resp_hdr, "content-length:");
            if (clh) content_len = atoi(clh + 15);
        }

        int got = 0;
        if (is_chunked) {
            for (;;) {
                char szline[32]; int si = 0;
                while (si < (int)sizeof(szline) - 1) {
                    int r = SSL_read(rpc_ssl, szline + si, 1);
                    if (r <= 0) goto done_retro;
                    si++;
                    if (si >= 2 && szline[si-2] == '\r' && szline[si-1] == '\n') break;
                }
                szline[si] = 0;
                long chunk_sz = strtol(szline, NULL, 16);
                if (chunk_sz <= 0) {
                    char trail[2]; SSL_read(rpc_ssl, trail, 2);
                    break;
                }
                if (got + (int)chunk_sz >= RETRO_BUF) {
                    char tmp[4096]; long left = chunk_sz;
                    while (left > 0) {
                        int r = SSL_read(rpc_ssl, tmp, left < (long)sizeof(tmp) ? (int)left : (int)sizeof(tmp));
                        if (r <= 0) goto done_retro;
                        left -= r;
                    }
                    char trail[2]; SSL_read(rpc_ssl, trail, 2);
                    got = 0;
                    continue;
                }
                int cread = 0;
                while (cread < (int)chunk_sz) {
                    int r = SSL_read(rpc_ssl, rbuf + got + cread, (int)chunk_sz - cread);
                    if (r <= 0) goto done_retro;
                    cread += r;
                }
                got += (int)chunk_sz;
                char trail[2]; SSL_read(rpc_ssl, trail, 2);
            }
        } else if (content_len > 0 && content_len < RETRO_BUF) {
            while (got < content_len) {
                int r = SSL_read(rpc_ssl, rbuf + got, content_len - got);
                if (r <= 0) goto done_retro;
                got += r;
            }
        }
        if (got <= 0) continue;
        rbuf[got] = 0;

        /* get canonical block miner */
        char block_miner[48] = {0};
        char *wo_hdr = strstr(rbuf, "\"woHeader\"");
        if (wo_hdr) jstr(wo_hdr, "primaryCoinbase", block_miner, sizeof(block_miner));
        if (!block_miner[0]) {
            char *cb = strstr(rbuf, "\"primaryCoinbase\":\"");
            if (cb) {
                cb += strlen("\"primaryCoinbase\":\"");
                int k = 0;
                while (*cb && *cb != '"' && k < 47) block_miner[k++] = *cb++;
                block_miner[k] = 0;
            }
        }

        struct miner_ws_stats *bm = block_miner[0] ? get_miner(block_miner) : NULL;
        if (bm) bm->canon_blocks++;
        retro_blocks++;

        /* parse workshares array */
        char *ws_start = strstr(rbuf, "\"workshares\":[");
        if (!ws_start) continue;
        ws_start += strlen("\"workshares\":[");
        while (*ws_start == ' ' || *ws_start == '\n') ws_start++;
        if (*ws_start == ']') continue;

        /* find end of workshares array */
        char *end_ws = ws_start;
        int depth = 1;
        for (; *end_ws && depth > 0; end_ws++) {
            if (*end_ws == '[') depth++;
            else if (*end_ws == ']') depth--;
        }

        int block_ws_count = 0;
        int block_matched = 0;
        int block_unseen = 0;
        char *scan = ws_start;

        /* each workshare has "hash":"..." — count and cross-reference */
        while (scan < end_ws) {
            /* find next workshare hash */
            char *h = strstr(scan, "\"hash\":\"");
            if (!h || h >= end_ws) break;
            h += strlen("\"hash\":\"");
            char wh[140] = {0}; int k = 0;
            while (*h && *h != '"' && k < 139) wh[k++] = *h++;
            wh[k] = 0;

            /* find this workshare's miner */
            char *mc = strstr(h, "\"primaryCoinbase\":\"");
            char wm[48] = {0};
            if (mc && mc < end_ws) {
                mc += strlen("\"primaryCoinbase\":\"");
                int j = 0;
                while (*mc && *mc != '"' && j < 47) wm[j++] = *mc++;
                wm[j] = 0;
            }

            block_ws_count++;

            /* did we see this workshare via subscription? */
            struct ws_entry *seen = ws_by_hash(wh);
            if (seen) {
                seen->included = 1;
                seen->included_in = bn;
                block_matched++;
                retro_matched++;
                /* update miner's ws_included */
                struct miner_ws_stats *sm = get_miner(seen->coinbase);
                if (sm) sm->ws_included++;
            } else {
                block_unseen++;
                retro_unseen++;
            }

            /* track per-miner workshare inclusion */
            if (wm[0]) {
                struct miner_ws_stats *wms = get_miner(wm);
                if (wms) wms->ws_in_blocks++;
            }

            scan = h;
        }

        retro_total_ws_in_blocks += block_ws_count;
        if (block_ws_count > 0) retro_blocks_with_ws++;

        printf("  block %-8lu  miner=%-44s  ws=%d (matched=%d unseen=%d)\n",
               bn, block_miner, block_ws_count, block_matched, block_unseen);
    }

done_retro:
    if (rpc_ssl) { SSL_shutdown(rpc_ssl); SSL_free(rpc_ssl); close(rpc_fd); }
    free(rbuf);

    /* Eligible workshares: exclude last 4 heights (not enough time to be included).
       Everything from the beginning is fine — we fetch blocks well past them. */
    unsigned long cutoff = (last_ws_height > 4) ? last_ws_height - 4 : 0;
    int eligible = 0, eligible_included = 0, eligible_missed = 0;

    /* reset per-miner ws_included/ws_seen for recount on eligible only */
    for (int i = 0; i < miner_count; i++) {
        miners[i].ws_seen = 0;
        miners[i].ws_included = 0;
    }
    /* reset per-powId stats */
    for (int i = 0; i < pow_count; i++) {
        pow_tbl[i].seen = 0;
        pow_tbl[i].included = 0;
    }

    {
        int cap = ws_n < WS_CAP ? ws_n : WS_CAP;
        for (int i = 0; i < cap; i++) {
            if (!ws_pool[i].used) continue;
            if (ws_pool[i].height > cutoff) continue;  /* too recent */
            eligible++;
            struct miner_ws_stats *m = get_miner(ws_pool[i].coinbase);
            if (m) m->ws_seen++;
            struct pow_stats *pw = get_pow(ws_pool[i].pow_id);
            if (pw) pw->seen++;
            if (ws_pool[i].included) {
                eligible_included++;
                if (m) m->ws_included++;
                if (pw) pw->included++;
            } else {
                eligible_missed++;
            }
        }
    }

    printf("\n--- Retrospective Summary ---\n");
    printf("Zone tip range:                  %lu - %lu\n", first_block, last_block);
    printf("Workshare range:                 %lu - %lu\n", first_ws_height, last_ws_height);
    printf("Blocks fetched:                  %d\n", retro_blocks);
    printf("Blocks with workshares:          %d\n", retro_blocks_with_ws);
    printf("Total workshares in blocks:      %d\n", retro_total_ws_in_blocks);
    if (retro_blocks > 0)
        printf("Avg workshares per block:        %.1f\n",
               1.0 * retro_total_ws_in_blocks / retro_blocks);

    printf("\nInclusion analysis (height <= %lu, excluding last 4):\n", cutoff);
    printf("  Eligible workshares:           %d\n", eligible);
    printf("  Included in canonical blocks:  %d\n", eligible_included);
    printf("  NOT included (wasted):         %d\n", eligible_missed);
    if (eligible > 0)
        printf("  Inclusion ratio:               %.1f%%\n",
               100.0 * eligible_included / eligible);

    /* per-powId breakdown */
    printf("\nInclusion by PoW algorithm:\n");
    printf("  %6s  %6s  %6s  %6s  %8s\n", "POWID", "SEEN", "INCL", "WASTE", "INCL%");
    for (int i = 0; i < pow_count; i++) {
        struct pow_stats *p = &pow_tbl[i];
        if (!p->used || p->seen == 0) continue;
        int waste = p->seen - p->included;
        float pct = 100.0f * p->included / p->seen;
        printf("  %6d  %6d  %6d  %6d  %7.1f%%\n",
               p->pow_id, p->seen, p->included, waste, pct);
    }

    /* build per-miner-per-powId combo table from eligible workshares */
    #define MAX_COMBOS (MAX_MINERS * MAX_POW_IDS)
    struct mp_combo {
        char coinbase[48];
        int pow_id;
        int seen;
        int included;
    };
    struct mp_combo combos[MAX_COMBOS];
    int combo_count = 0;

    {
        int cap = ws_n < WS_CAP ? ws_n : WS_CAP;
        for (int i = 0; i < cap; i++) {
            if (!ws_pool[i].used) continue;
            if (ws_pool[i].height > cutoff) continue;
            /* find or create combo */
            int ci = -1;
            for (int j = 0; j < combo_count; j++) {
                if (strcmp(combos[j].coinbase, ws_pool[i].coinbase) == 0 &&
                    combos[j].pow_id == ws_pool[i].pow_id) {
                    ci = j; break;
                }
            }
            if (ci < 0 && combo_count < MAX_COMBOS) {
                ci = combo_count++;
                memset(&combos[ci], 0, sizeof(combos[ci]));
                strncpy(combos[ci].coinbase, ws_pool[i].coinbase, 47);
                combos[ci].pow_id = ws_pool[i].pow_id;
            }
            if (ci < 0) continue;
            combos[ci].seen++;
            if (ws_pool[i].included) combos[ci].included++;
        }
    }

    /* sort combos by seen desc */
    for (int i = 0; i < combo_count - 1; i++)
        for (int j = i + 1; j < combo_count; j++)
            if (combos[j].seen > combos[i].seen) {
                struct mp_combo tmp = combos[i];
                combos[i] = combos[j]; combos[j] = tmp;
            }

    printf("\n  %-44s  %5s  %6s  %6s  %6s  %8s\n",
           "ADDRESS", "POW", "SEEN", "INCL", "WASTE", "INCL%%");
    for (int i = 0; i < combo_count; i++) {
        struct mp_combo *c = &combos[i];
        if (c->seen == 0) continue;
        int waste = c->seen - c->included;
        float pct = 100.0f * c->included / c->seen;
        printf("  %-44s  %5d  %6d  %6d  %6d  %7.1f%%\n",
               c->coinbase, c->pow_id, c->seen, c->included, waste, pct);
    }
    printf("================================================\n");

done_rpc:
done:
    free(buf);
    SSL_CTX_free(ctx);
    return 0;
}
