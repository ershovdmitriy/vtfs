#ifndef VTFS_HTTP_H
#define VTFS_HTTP_H

#include <linux/types.h>

#define VTFS_IO_CHUNK 32768

/* A non-NULL payload selects POST. The caller frees the response with kvfree. */
int vtfs_request(const char *ip, u16 port, const char *path, const void *payload,
                 size_t payload_len, unsigned char **response, size_t *len);

#endif
