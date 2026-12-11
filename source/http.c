#include <linux/inet.h>
#include <linux/net.h>
#include <linux/slab.h>
#include <net/sock.h>

#include "http.h"

#define HEADER_LIMIT 4096
#define BODY_LIMIT 65536

/* The server sends HTTP/1.0, Content-Length and an uncompressed binary body. */
static int parse_response(char *buf, size_t used, size_t *length) {
  char *boundary, *line, *headers = buf;
  size_t header_len, body_len = 0;
  bool have_length = false;

  buf[used] = 0;
  boundary = strstr(buf, "\r\n\r\n");
  if (!boundary)
    return -EPROTO;
  header_len = boundary - buf + 4;
  if (header_len > HEADER_LIMIT)
    return -EMSGSIZE;
  *boundary = 0;
  line = strsep(&headers, "\n");
  if (!strncmp(line, "HTTP/1.0 404 ", 13))
    return -ENOENT;
  if (!strncmp(line, "HTTP/1.0 400 ", 13))
    return -EINVAL;
  if (!strncmp(line, "HTTP/1.0 409 ", 13))
    return -EEXIST;
  if (!strncmp(line, "HTTP/1.0 423 ", 13))
    return -ENOTEMPTY;
  if (!strncmp(line, "HTTP/1.0 422 ", 13))
    return -ENOTDIR;
  if (!strncmp(line, "HTTP/1.0 403 ", 13))
    return -EISDIR;
  if (!strncmp(line, "HTTP/1.0 413 ", 13))
    return -EFBIG;
  if (strncmp(line, "HTTP/1.0 200 ", 13))
    return -EIO;
  while ((line = strsep(&headers, "\n"))) {
    if (!strncasecmp(line, "Content-Length:", 15)) {
      unsigned int n;

      if (have_length || kstrtouint(strim(line + 15), 10, &n))
        return -EPROTO;
      body_len = n;
      have_length = true;
    }
  }
  if (!have_length || body_len > BODY_LIMIT || body_len != used - header_len ||
      body_len < 5 || memcmp(buf + header_len, "VTFS1", 5))
    return -EPROTO;
  *length = body_len - 5;
  memmove(buf, buf + header_len + 5, *length);
  return 0;
}

static int send_all(struct socket *sock, const void *data, size_t size) {
  struct msghdr msg = { .msg_flags = MSG_NOSIGNAL };
  while (size) {
    struct kvec vec = { .iov_base = (void *)data, .iov_len = size };
    int ret = kernel_sendmsg(sock, &msg, &vec, 1, size);
    if (ret <= 0)
      return ret ? ret : -EPIPE;
    data += ret;
    size -= ret;
  }
  return 0;
}

int vtfs_request(const char *ip, u16 port, const char *path, const void *payload,
                 size_t payload_len, unsigned char **response, size_t *len) {
  struct sockaddr_in addr = { .sin_family = AF_INET, .sin_port = htons(port) };
  struct socket *sock;
  const size_t limit = HEADER_LIMIT + BODY_LIMIT;
  char request[192], *buf;
  size_t used = 0;
  int request_len;
  int ret;

  if (!port || !in4_pton(ip, -1, (u8 *)&addr.sin_addr.s_addr, -1, NULL))
    return -EINVAL;
  request_len = snprintf(request, sizeof(request),
                         "%s %s HTTP/1.0\r\nHost: %pI4:%u\r\nContent-Length: %zu\r\n\r\n",
                         payload ? "POST" : "GET", path, &addr.sin_addr.s_addr,
                         port, payload_len);
  if (request_len >= sizeof(request))
    return -EINVAL;
  ret = sock_create_kern(&init_net, AF_INET, SOCK_STREAM, IPPROTO_TCP, &sock);
  if (ret)
    return ret;
  sock->sk->sk_sndtimeo = 5 * HZ;
  sock->sk->sk_rcvtimeo = 5 * HZ;
  ret = kernel_connect(sock, (struct sockaddr *)&addr, sizeof(addr), 0);
  if (ret)
    goto close;
  ret = send_all(sock, request, request_len);
  if (!ret && payload_len)
    ret = send_all(sock, payload, payload_len);
  if (ret)
    goto close;
  buf = kvmalloc(limit + 1, GFP_KERNEL);
  if (!buf) {
    ret = -ENOMEM;
    goto close;
  }
  do {
    struct msghdr recv = {};
    struct kvec vec = { .iov_base = buf + used, .iov_len = limit + 1 - used };
    ret = kernel_recvmsg(sock, &recv, &vec, 1, vec.iov_len, 0);
    if (ret <= 0)
      break;
    used += ret;
  } while (used <= limit);
  if (used > limit)
    ret = -EMSGSIZE;
  if (!ret)
    ret = parse_response(buf, used, len);
  if (ret)
    kvfree(buf);
  else
    *response = (unsigned char *)buf;
close:
  sock_release(sock);
  return ret;
}
