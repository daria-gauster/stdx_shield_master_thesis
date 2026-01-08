/* Shared pipe buffer interface - for inclusion in both enclave and app */
#ifndef SHARED_PIPE_BUFFER_H
#define SHARED_PIPE_BUFFER_H

#include <stdint.h>
#include <stddef.h>
#include <sys/types.h>

/* Shared pipe I/O functions - compiled in both enclave and app */
int shared_write_to_device(int fd, const uint8_t *data, size_t size);
int shared_read_from_device(int fd, uint8_t *buf, size_t size);

#endif /* SHARED_PIPE_BUFFER_H */
