/* Test-only usbfs interposer. No ioctl is forwarded to the kernel. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <limits.h>
#include <linux/usbdevice_fs.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>

enum { CLAIM = 1, CLAIM_FALLBACK, ALT, BULK_IN, BULK_OUT };
#define MAX_NODES 8

static int fail(int error) {
    errno = error;
    return -1;
}

static int reject(const char *reason) {
    fprintf(stderr, "usbfs fixture: %s\n", reason);
    return fail(EPROTO);
}

static int send_all(int fd, const void *data, size_t size) {
    const char *p = data;
    while (size) {
        ssize_t n = send(fd, p, size, MSG_NOSIGNAL);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) return -1;
        if (n == 0) return fail(EPIPE);
        p += n;
        size -= (size_t)n;
    }
    return 0;
}

static int recv_all(int fd, void *data, size_t size) {
    char *p = data;
    while (size) {
        ssize_t n = recv(fd, p, size, 0);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) return -1;
        if (n == 0) return fail(EPIPE);
        p += n;
        size -= (size_t)n;
    }
    return 0;
}

static int rpc_fd(void) {
    const char *text = getenv("FASTBOOT_TEST_RPC_FD");
    if (!text || !*text) return reject("missing inherited fixture socket");
    char *end;
    errno = 0;
    long fd = strtol(text, &end, 10);
    if (errno || *end || fd < 3 || fd > INT_MAX) return reject("invalid fixture socket descriptor");
    int domain, type;
    socklen_t size = sizeof(domain);
    if (getsockopt((int)fd, SOL_SOCKET, SO_DOMAIN, &domain, &size) != 0 || domain != AF_UNIX) {
        return reject("fixture socket is not AF_UNIX");
    }
    size = sizeof(type);
    if (getsockopt((int)fd, SOL_SOCKET, SO_TYPE, &type, &size) != 0 || type != SOCK_STREAM) {
        return reject("fixture socket is not SOCK_STREAM");
    }
    return (int)fd;
}

/* Resolve which private fixture node (0..N-1) the ioctl fd refers to. */
static int fixture_node(int fd) {
    const char *list = getenv("FASTBOOT_TEST_NODES");
    if (!list || !*list) return reject("FASTBOOT_TEST_NODES is not set");
    char *copy = strdup(list);
    if (!copy) return reject("out of memory");

    struct stat opened;
    if (fstat(fd, &opened) != 0 || !S_ISREG(opened.st_mode)) {
        free(copy);
        return reject("USB ioctl fd is not a private fixture inode");
    }

    int index = -1;
    char *save = NULL;
    int i = 0;
    for (const char *path = strtok_r(copy, ":", &save); path;
         path = strtok_r(NULL, ":", &save), i++) {
        if (i >= MAX_NODES) {
            free(copy);
            return reject("too many fixture nodes");
        }
        struct stat node;
        if (stat(path, &node) != 0 || !S_ISREG(node.st_mode)) {
            free(copy);
            return reject("fixture node is not a regular file");
        }
        if (node.st_dev == opened.st_dev && node.st_ino == opened.st_ino) {
            index = i;
            break;
        }
    }
    free(copy);
    if (index < 0) return reject("USB ioctl fd is not a private fixture inode");
    return index;
}

/* One synchronous exchange from the Fastboot CLI thread. All fields big-endian. */
static int rpc(int node, uint32_t op, uint32_t a, uint32_t b, uint32_t timeout, void *data) {
    int fd = rpc_fd();
    if (fd < 0) return -1;
    const uint32_t header[] = {htonl(op), htonl((uint32_t)node), htonl(a), htonl(b), htonl(timeout)};
    uint32_t reply;
    if (send_all(fd, header, sizeof(header)) < 0 ||
        (op == BULK_OUT && send_all(fd, data, b) < 0) ||
        recv_all(fd, &reply, sizeof(reply)) < 0) {
        return reject("fixture socket exchange failed");
    }
    /* USBDEVFS_BULK returns the actual length; len is an input, not writeback. */
    int32_t actual = (int32_t)ntohl(reply);
    if (actual < -4095) return reject("invalid fixture errno");
    if (actual < 0) return fail(-actual);
    if ((uint32_t)actual > ((op == BULK_IN || op == BULK_OUT) ? b : 0)) {
        return reject("fixture completion exceeds request");
    }
    if (op == BULK_IN && recv_all(fd, data, (size_t)actual) < 0) {
        return reject("fixture IN data truncated");
    }
    return actual;
}

#ifdef __BIONIC__
int ioctl(int fd, int request, ...) {
#else
int ioctl(int fd, unsigned long request, ...) {
#endif
    uint32_t code = (uint32_t)request;
    if (_IOC_TYPE(code) != 'U') return fail(ENOTTY);
    if (code != USBDEVFS_DISCONNECT_CLAIM && code != USBDEVFS_CLAIMINTERFACE &&
        code != USBDEVFS_SETINTERFACE && code != USBDEVFS_BULK) {
        return reject("unsupported USB ioctl");
    }

    int node = fixture_node(fd);
    if (node < 0) return node;

    va_list ap;
    va_start(ap, request);
    void *arg = va_arg(ap, void *);
    va_end(ap);
    if (!arg) return reject("missing USB ioctl argument");

    switch (code) {
    case USBDEVFS_DISCONNECT_CLAIM: {
        const struct usbdevfs_disconnect_claim *claim = arg;
        if (claim->driver[0]) return reject("unexpected driver restriction");
        return rpc(node, CLAIM, claim->interface, claim->flags, 0, NULL);
    }
    case USBDEVFS_CLAIMINTERFACE:
        return rpc(node, CLAIM_FALLBACK, *(const unsigned int *)arg, 0, 0, NULL);
    case USBDEVFS_SETINTERFACE: {
        const struct usbdevfs_setinterface *alt = arg;
        return rpc(node, ALT, alt->interface, alt->altsetting, 0, NULL);
    }
    case USBDEVFS_BULK: {
        const struct usbdevfs_bulktransfer *bulk = arg;
        if (!bulk->data || bulk->len == 0 || bulk->len > 256 * 1024) {
            return reject("out-of-range USB bulk buffer");
        }
        return rpc(node, bulk->ep & 0x80 ? BULK_IN : BULK_OUT,
                   bulk->ep, bulk->len, bulk->timeout, bulk->data);
    }
    default:
        return reject("unsupported USB ioctl");
    }
}
