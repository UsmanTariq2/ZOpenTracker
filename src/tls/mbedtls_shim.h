#ifndef ZOPENTRACKER_MBEDTLS_SHIM_H
#define ZOPENTRACKER_MBEDTLS_SHIM_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct zot_tls_server zot_tls_server;
typedef struct zot_tls_session zot_tls_session;

typedef ptrdiff_t (*zot_tls_recv_fn)(
    void *context,
    unsigned char *buffer,
    size_t length
);
typedef ptrdiff_t (*zot_tls_send_fn)(
    void *context,
    const unsigned char *buffer,
    size_t length
);

enum {
    ZOT_TLS_MIN_1_2 = 12,
    ZOT_TLS_MIN_1_3 = 13
};

zot_tls_server *zot_tls_server_create(
    const char *certificate_chain_file,
    const char *private_key_file,
    int minimum_version,
    char *error_buffer,
    size_t error_buffer_length
);

void zot_tls_server_destroy(zot_tls_server *server);

zot_tls_session *zot_tls_session_create(
    zot_tls_server *server,
    void *io_context,
    zot_tls_recv_fn receive,
    zot_tls_send_fn send,
    char *error_buffer,
    size_t error_buffer_length
);

void zot_tls_session_destroy(zot_tls_session *session);

int zot_tls_handshake(
    zot_tls_session *session,
    char *error_buffer,
    size_t error_buffer_length
);

ptrdiff_t zot_tls_read(
    zot_tls_session *session,
    unsigned char *buffer,
    size_t length,
    char *error_buffer,
    size_t error_buffer_length
);

ptrdiff_t zot_tls_write(
    zot_tls_session *session,
    const unsigned char *buffer,
    size_t length,
    char *error_buffer,
    size_t error_buffer_length
);

int zot_tls_close_notify(zot_tls_session *session);
const char *zot_tls_version(void);

ptrdiff_t zot_tls_certificate_inspect(
    const char *certificate_file,
    char *output,
    size_t output_length,
    char *error_buffer,
    size_t error_buffer_length
);

int zot_tls_generate_csr(
    const char *hostname,
    unsigned char *csr_output,
    size_t csr_output_length,
    unsigned char *key_output,
    size_t key_output_length,
    char *error_buffer,
    size_t error_buffer_length
);

int zot_tls_generate_self_signed(
    const char *hostname,
    const char *not_before,
    const char *not_after,
    unsigned char *certificate_output,
    size_t certificate_output_length,
    unsigned char *key_output,
    size_t key_output_length,
    char *error_buffer,
    size_t error_buffer_length
);

#ifdef __cplusplus
}
#endif

#endif
