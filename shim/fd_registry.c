// FD registry: hash table for tracking protected file descriptors
// Thread-safe with pthread mutex

#include "fd_registry.h"
#include <stdio.h>
#include <string.h>
#include <pthread.h>
#include <stdint.h>

static pthread_mutex_t g_fd_registry_lock = PTHREAD_MUTEX_INITIALIZER;

// Secure memory clear
static void secure_memzero(void *ptr, size_t len)
{
    volatile unsigned char *p = (volatile unsigned char *)ptr;
    while (len--) {
        *p++ = 0;
    }
}

static fd_entry_t g_fd_hash_table[HASH_TABLE_SIZE];
static fd_entry_t g_fd_pool[MAX_PROTECTED_FDS]; // allocated pool for collission chain
static int g_pool_index = 0; // tracks next available entry in the pool
static int g_fd_count = 0;

// Multiplicative hash for better distribution
static int hash_fd(int fd)
{
    /* Multiplicative hash - better distribution than modulo */
    uint32_t h = (uint32_t)fd;
    h = ((h >> 16) ^ h) * 0x45d9f3b;
    h = ((h >> 16) ^ h) * 0x45d9f3b;
    h = (h >> 16) ^ h;
    return (int)(h % HASH_TABLE_SIZE);
}

int fd_registry_init(void)
{
    pthread_mutex_lock(&g_fd_registry_lock);
    
    // Clear hash table and pool
    secure_memzero(g_fd_hash_table, sizeof(g_fd_hash_table));
    secure_memzero(g_fd_pool, sizeof(g_fd_pool));
    // Initialize next pointers
    for (int i = 0; i < HASH_TABLE_SIZE; ++i) {
        g_fd_hash_table[i].next = NULL;
        g_fd_hash_table[i].in_use = 0;
    }
    for (int i = 0; i < MAX_PROTECTED_FDS; ++i) {
        g_fd_pool[i].next = NULL;
        g_fd_pool[i].in_use = 0;
    }
    // Reset counters
    g_pool_index = 0;
    g_fd_count = 0;
    
    pthread_mutex_unlock(&g_fd_registry_lock);
    return 0;
}

void fd_registry_cleanup(void)
{
    pthread_mutex_lock(&g_fd_registry_lock);
    
    secure_memzero(g_fd_hash_table, sizeof(g_fd_hash_table));
    secure_memzero(g_fd_pool, sizeof(g_fd_pool));
    // Initialize next pointers
    for (int i = 0; i < HASH_TABLE_SIZE; ++i) {
        g_fd_hash_table[i].next = NULL;
        g_fd_hash_table[i].in_use = 0;
    }
    for (int i = 0; i < MAX_PROTECTED_FDS; ++i) {
        g_fd_pool[i].next = NULL;
        g_fd_pool[i].in_use = 0;
    }
    // Reset counters
    g_pool_index = 0;
    g_fd_count = 0;
    
    pthread_mutex_unlock(&g_fd_registry_lock);
    printf("[FD_REGISTRY] Cleaned up registry\n");
}

fd_entry_t* fd_registry_get(int fd)
{
    pthread_mutex_lock(&g_fd_registry_lock);
    
    int hash = hash_fd(fd);
    fd_entry_t *entry = &g_fd_hash_table[hash];
    
    if (entry->in_use && entry->fd == fd) {
        pthread_mutex_unlock(&g_fd_registry_lock);
        return entry;
    }
    
    entry = entry->next;
    while (entry != NULL) {
        if (entry->fd == fd) {
            pthread_mutex_unlock(&g_fd_registry_lock);
            return entry;
        }
        entry = entry->next;
    }
    
    pthread_mutex_unlock(&g_fd_registry_lock);
    return NULL;
}

int fd_registry_add(int fd, fd_role_t role)
{
    pthread_mutex_lock(&g_fd_registry_lock);
    
    if (g_fd_count >= MAX_PROTECTED_FDS) {
        pthread_mutex_unlock(&g_fd_registry_lock);
        return -1;
    }
    
    /* Check if already exists (inline to avoid recursive lock) */
    int hash = hash_fd(fd);
    fd_entry_t *check = &g_fd_hash_table[hash];
    if (check->in_use && check->fd == fd) {
        pthread_mutex_unlock(&g_fd_registry_lock);
        return -1;
    }
    check = check->next;
    while (check != NULL) {
        if (check->fd == fd) {
            pthread_mutex_unlock(&g_fd_registry_lock);
            return -1;
        }
        check = check->next;
    }
    
    fd_entry_t *slot = &g_fd_hash_table[hash];
    
    if (!slot->in_use) {
        slot->fd = fd;
        slot->role = role;
        slot->initialized = 0;
        slot->in_use = 1;
        slot->iv_initialized = 0;
        slot->peer_fd = -1;
        slot->next = NULL;
        g_fd_count++;
        pthread_mutex_unlock(&g_fd_registry_lock);
        return 0;
    }
    
    if (g_pool_index >= MAX_PROTECTED_FDS) {
        pthread_mutex_unlock(&g_fd_registry_lock);
        return -1;
    }
    
    fd_entry_t *new_entry = &g_fd_pool[g_pool_index++];
    new_entry->fd = fd;
    new_entry->role = role;
    new_entry->initialized = 0;
    new_entry->iv_initialized = 0;
    new_entry->peer_fd = -1;
    new_entry->in_use = 1;
    new_entry->next = slot->next;
    slot->next = new_entry;
    
    g_fd_count++;
    pthread_mutex_unlock(&g_fd_registry_lock);
    return 0;
}

int fd_registry_remove(int fd)
{
    pthread_mutex_lock(&g_fd_registry_lock);
    
    int hash = hash_fd(fd);
    fd_entry_t *entry = &g_fd_hash_table[hash];
    fd_entry_t *prev = NULL;
    
    if (entry->in_use && entry->fd == fd) {
        // FD is in the main hash table slot
        if (entry->next == NULL) {
            // main slot has no collision chain
            secure_memzero(entry, sizeof(fd_entry_t)); // SECURITY FIX: use secure clear
            entry->in_use = 0;
            entry->next = NULL; // reset next pointer
        } else {
            // main slot has a collision chain
            fd_entry_t *next = entry->next; // get the first entry in the chain
            
            entry->fd = next->fd; // move the first entry to the main slot
            entry->role = next->role;
            entry->initialized = next->initialized;
            entry->in_use = next->in_use;
            entry->next = next->next;

            // Clear the removed entry from the chain
            secure_memzero(next, sizeof(fd_entry_t)); // SECURITY FIX: use secure clear
        }
        g_fd_count--;
        pthread_mutex_unlock(&g_fd_registry_lock);
        return 0;
    }
    
    //if not in main slot, search the FD in chain
    prev = entry;
    entry = entry->next;
    while (entry != NULL) {
        if (entry->fd == fd) {
            //in chain -> unlink and clear 
            prev->next = entry->next;
            secure_memzero(entry, sizeof(fd_entry_t)); // SECURITY FIX: use secure clear
            g_fd_count--;
            pthread_mutex_unlock(&g_fd_registry_lock);
            return 0;
        }
        prev = entry;
        entry = entry->next;
    }
    
    pthread_mutex_unlock(&g_fd_registry_lock);
    return -1;
}

int fd_registry_is_protected(int fd)
{
    return fd_registry_get(fd) != NULL ? 1 : 0;
}

void fd_registry_print_stats(void)
{
    printf("[FD_REGISTRY] Active FDs: %d/%d, Pool used: %d/%d\n", 
           g_fd_count, MAX_PROTECTED_FDS, g_pool_index, MAX_PROTECTED_FDS);
}