/* ADB test-only usbfs peer. Never forwards any ioctl to the kernel. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/usbdevice_fs.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

enum { CLAIM = 1, OUT, IN, DISCARD, CLOSED, LEGACY, ALT };
#define LIMIT (64 * 1024)
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static int owner = -1;
static struct usbdevfs_urb *input, *output;
static int output_result;

static int bad(const char *what) {
    fprintf(stderr, "adb USB fixture: %s\n", what);
    return -EPROTO;
}

static int rpc(unsigned op, unsigned endpoint, unsigned len, void *buf) {
    const char *env = getenv("ADB_USB_FIXTURE_RPC");
    if (!env || len > LIMIT) return bad("invalid fixture RPC arguments");
    char *end;
    long fd = strtol(env, &end, 10);
    int type;
    socklen_t size = sizeof(type);
    if (end == env || *end || fd < 3 || fd > INT32_MAX ||
        getsockopt((int)fd, SOL_SOCKET, SO_TYPE, &type, &size) != 0 || type != SOCK_SEQPACKET) {
        return bad("missing private fixture socket");
    }
    uint32_t fields[] = { htonl(op), htonl(endpoint), htonl(len) };
    struct iovec parts[] = {{fields, sizeof(fields)}, {buf, len}};
    struct msghdr msg = {.msg_iov = parts, .msg_iovlen = op == OUT && len ? 2 : 1};
    const size_t tx = sizeof(fields) + (op == OUT ? len : 0);
    if (sendmsg((int)fd, &msg, MSG_NOSIGNAL) != (ssize_t)tx) return bad("fixture request failed");
    uint32_t reply;
    struct iovec rx[] = {{&reply, sizeof(reply)}, {buf, len}};
    struct msghdr response = {.msg_iov = rx, .msg_iovlen = op == IN ? 2 : 1};
    ssize_t n = recvmsg((int)fd, &response, 0);
    if (n < (ssize_t)sizeof(reply) || response.msg_flags & MSG_TRUNC) return bad("fixture reply truncated");
    int32_t val = (int32_t)ntohl(reply);
    if (val < -4095 || (val >= 0 && (unsigned)val > (op == OUT || op == IN ? len : 0)) ||
        n != (ssize_t)sizeof(reply) + (op == IN && val > 0 ? val : 0)) {
        return bad("invalid fixture completion count");
    }
    return val;
}

static int is_fixture(int fd) {
    const char *path = getenv("ADB_USB_FIXTURE_NODE");
    struct stat f, p;
    return path && fstat(fd, &f) == 0 && stat(path, &p) == 0 && S_ISREG(f.st_mode) &&
           S_ISREG(p.st_mode) && f.st_dev == p.st_dev && f.st_ino == p.st_ino;
}

static int usbfs(int fd, uint32_t code, void *arg) {
    if (!is_fixture(fd)) return bad("ioctl fd is not the private regular-file USB fixture");
    if (!arg) return bad("missing usbfs argument");
    if (code == USBDEVFS_CLAIMINTERFACE || code == USBDEVFS_DISCONNECT_CLAIM) {
        if (owner != -1) return bad("second claim before exclusive close");
        unsigned iface = code == USBDEVFS_CLAIMINTERFACE ? *(unsigned *)arg :
                         ((struct usbdevfs_disconnect_claim *)arg)->interface;
        int rc = rpc(CLAIM, iface, 0, NULL);
        if (rc == 0) owner = fd;
        return rc;
    }
    if (fd != owner) return bad("usbfs I/O on unclaimed descriptor");
    switch (code) {
    case USBDEVFS_SETINTERFACE: {
        struct usbdevfs_setinterface *a = arg;
        return rpc(ALT, a->interface, a->altsetting, NULL);
    }
    case USBDEVFS_BULK: {
        struct usbdevfs_bulktransfer *b = arg;
        return rpc(LEGACY, b->ep, b->len, NULL);
    }
    case USBDEVFS_SUBMITURB: {
        struct usbdevfs_urb *u = arg;
        if (u->type != USBDEVFS_URB_TYPE_BULK || u->buffer_length < 0 ||
            (unsigned)u->buffer_length > LIMIT || (u->buffer_length && !u->buffer)) {
            return bad("wrong URB type or buffer length");
        }
        if (u->endpoint == 0x83 && !input && u->buffer_length > 0 && u->buffer_length % 64 == 0) {
            input = u;
        } else if (u->endpoint == 0x04 && !output) {
            output = u;
            output_result = rpc(OUT, u->endpoint, (unsigned)u->buffer_length, u->buffer);
        } else {
            return bad("wrong endpoint or overlapping same-direction URB");
        }
        return 0;
    }
    case USBDEVFS_REAPURBNDELAY: {
        struct usbdevfs_urb *u;
        int actual;
        if (output) {
            u = output;
            actual = output_result;
            output = NULL;
        } else if (input) {
            u = input;
            actual = rpc(IN, u->endpoint, (unsigned)u->buffer_length, u->buffer);
            if (actual == -EAGAIN) return actual;
            input = NULL;
        } else {
            return -EAGAIN;
        }
        u->status = actual < 0 ? actual : 0;
        u->actual_length = actual < 0 ? 0 : actual;
        *(struct usbdevfs_urb **)arg = u;
        return 0;
    }
    case USBDEVFS_DISCARDURB:
        if (arg != input && arg != output) return -EINVAL;
        return rpc(DISCARD, ((struct usbdevfs_urb *)arg)->endpoint, 0, NULL);
    default:
        return bad("unexpected usbfs ioctl");
    }
}

#ifdef __BIONIC__
int ioctl(int fd, int request, ...) {
#else
int ioctl(int fd, unsigned long request, ...) {
#endif
    const uint32_t code = (uint32_t)request;
    // Rust's TCP client also uses FIONBIO; preserve that socket-only contract
    // without allowing any other intercepted ioctl through to the host.
    if (_IOC_TYPE(code) != 'U' && code != FIONBIO) { errno = ENOTTY; return -1; }
    va_list ap;
    va_start(ap, request);
    void *arg = va_arg(ap, void *);
    va_end(ap);
    if (code == FIONBIO) {
        int type;
        socklen_t n = sizeof(type);
        if (!arg || getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &n) != 0) { errno = ENOTTY; return -1; }
        int flags = fcntl(fd, F_GETFL);
        return flags < 0 ? flags : fcntl(fd, F_SETFL, *(const int *)arg ? flags | O_NONBLOCK : flags & ~O_NONBLOCK);
    }
    pthread_mutex_lock(&lock);
    int rc = usbfs(fd, code, arg);
    pthread_mutex_unlock(&lock);
    if (rc < 0) { errno = -rc; return -1; }
    return rc;
}

int close(int fd) {
    pthread_mutex_lock(&lock);
    int rc = (int)syscall(SYS_close, fd);
    const int saved = errno;
    if (fd == owner && owner != -1) {
        if (rc != 0) bad("private owner FD did not close");
        rpc(CLOSED, 0, 0, NULL);
        input = output = NULL;
        owner = -1;
    }
    pthread_mutex_unlock(&lock);
    errno = saved;
    return rc;
}
