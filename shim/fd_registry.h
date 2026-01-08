#ifndef FD_REGISTRY_H
#define FD_REGISTRY_H

#include <stddef.h>
#include <stdint.h>

#define MAX_PROTECTED_FDS 64
#define HASH_TABLE_SIZE 128

typedef enum {
    FD_ROLE_READER = 0,
    FD_ROLE_WRITER = 1
} fd_role_t;

typedef struct fd_entry {
    int fd;
    fd_role_t role;
    int initialized;
    int in_use;
    uint8_t iv[12];              /* IV field for encrypted streams (matches STREAM_IV_SIZE) */
    int iv_initialized;          /* Track if IV has been set */
    int peer_fd;                 /* Peer FD for pipes (reader <-> writer) */
    struct fd_entry *next;       /* pointer to the next entry in separated chaining */
} fd_entry_t;

// Public API
int fd_registry_init(void);
void fd_registry_cleanup(void);
int fd_registry_add(int fd, fd_role_t role);
fd_entry_t* fd_registry_get(int fd);
int fd_registry_remove(int fd);
int fd_registry_is_protected(int fd);
void fd_registry_print_stats(void);

#endif // FD_REGISTRY_H