#ifndef THESIS_SHIELD_H
#define THESIS_SHIELD_H

#include <unistd.h> 
#include <sys/types.h>
#include <poll.h>
#include <sgx_urts.h>

// Shim layer
int pipe_s(int pipefd[2]);
ssize_t thesis_read(int fd, void *buf, size_t count);
ssize_t thesis_write(int fd, const void *buf, size_t count);
int thesis_poll(struct pollfd *fds, nfds_t nfds, int timeout);
int thesis_close(int fd);

// Enclave initialization
int initialize_enclave(void); // legacy single global instance (optional)
void cleanup_enclave(void);

// Explicit multi-instance helpers for tests
int shield_create_enclave(sgx_enclave_id_t* out_eid);
void shield_destroy_enclave(sgx_enclave_id_t eid);

#endif