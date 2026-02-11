#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <netdb.h>
#include <errno.h>

#define BUF_SIZE 4096

static int tcp_connect(const char *host, const char *port)
{
    struct addrinfo hints = { .ai_family = AF_UNSPEC, .ai_socktype = SOCK_STREAM };
    struct addrinfo *res, *rp;

    int err = getaddrinfo(host, port, &hints, &res);
    if (err) {
        fprintf(stderr, "getaddrinfo(%s:%s): %s\n", host, port, gai_strerror(err));
        return -1;
    }

    int fd = -1;
    for (rp = res; rp; rp = rp->ai_next) {
        fd = socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
        if (fd < 0) continue;
        if (connect(fd, rp->ai_addr, rp->ai_addrlen) == 0) break;
        close(fd);
        fd = -1;
    }
    freeaddrinfo(res);

    if (fd < 0)
        fprintf(stderr, "connect(%s:%s): failed\n", host, port);
    return fd;
}

static int send_line(int fd, const char *json)
{
    size_t len = strlen(json);
    char buf[BUF_SIZE];
    snprintf(buf, sizeof(buf), "%s\n", json);
    len = strlen(buf);

    ssize_t n = write(fd, buf, len);
    if (n < 0) {
        perror("write");
        return -1;
    }
    printf(">>> %s", buf);
    return 0;
}

/* Read lines from the socket and print any mining.notify */
static void read_loop(int fd)
{
    char buf[BUF_SIZE];
    size_t off = 0;

    for (;;) {
        ssize_t n = read(fd, buf + off, sizeof(buf) - off - 1);
        if (n <= 0) {
            if (n == 0) printf("-- connection closed --\n");
            else        perror("read");
            return;
        }
        off += n;
        buf[off] = '\0';

        /* process complete lines (delimited by \n) */
        char *line_start = buf;
        char *nl;
        while ((nl = strchr(line_start, '\n')) != NULL) {
            *nl = '\0';
            if (strlen(line_start) > 0) {
                /* highlight mining.notify lines */
                if (strstr(line_start, "mining.notify"))
                    printf("\n=== mining.notify ===\n%s\n=====================\n\n", line_start);
                else
                    printf("<<< %s\n", line_start);
            }
            line_start = nl + 1;
        }

        /* move leftover partial line to front of buffer */
        size_t remaining = off - (line_start - buf);
        if (remaining > 0)
            memmove(buf, line_start, remaining);
        off = remaining;
    }
}

static void run_pool(const char *host, const char *port, const char *label)
{
    printf("\n========================================\n");
    printf("  Connecting to %s  (%s:%s)\n", label, host, port);
    printf("========================================\n");

    int fd = tcp_connect(host, port);
    if (fd < 0) return;
    printf("-- connected --\n");

    /* stratum: mining.subscribe */
    send_line(fd,
        "{\"id\":1,\"method\":\"mining.subscribe\","
        "\"params\":[\"stratum-sniff/0.1\"]}");

    /* stratum: mining.authorize with a dummy worker */
    send_line(fd,
        "{\"id\":2,\"method\":\"mining.authorize\","
        "\"params\":[\"0x00417772b45ECc5A47F6dAAF2d4e52BDce25B544.sniff\",\"x\"]}");

    /* sit and read everything the pool sends */
    read_loop(fd);

    close(fd);
}

int main(void)
{
    setbuf(stdout, NULL);           /* unbuffered so we see output immediately */

    run_pool("us2.quai.herominers.com",      "1185", "HeroMiners");
    // run_pool("quai-kawpow-us.kryptex.network","7043", "Kryptex");

    return 0;
}
