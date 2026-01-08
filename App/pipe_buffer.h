/* Shared pipe buffer interface */
#ifndef PIPE_BUFFER_H
#define PIPE_BUFFER_H

#include <stdint.h>
#include <stddef.h>

/* Direct pipe I/O functions (not OCALLs - direct linkage) */
int direct_write_to_device(int fd, const uint8_t *data, size_t size);
int direct_read_from_device(int fd, uint8_t *buf, size_t size);

#endif /* PIPE_BUFFER_H */
