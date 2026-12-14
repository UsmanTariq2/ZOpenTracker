#include "mbedtls_shim.h"

#include "mbedtls/error.h"
#include "mbedtls/net_sockets.h"
#include "mbedtls/oid.h"
#include "mbedtls/pk.h"
#include "mbedtls/ssl.h"
#include "mbedtls/ssl_ciphersuites.h"
#include "mbedtls/version.h"
#include "mbedtls/x509_crt.h"
#include "mbedtls/x509_csr.h"
#include "psa/crypto.h"
#include "tf-psa-crypto/build_info.h"

#if !defined(MBEDTLS_THREADING_C) || !defined(MBEDTLS_THREADING_PTHREAD)
#error "Concurrent tracker and management TLS workers require the PSA pthread backend"
#endif

#if TF_PSA_CRYPTO_VERSION_NUMBER != 0x01030000
#error "Refresh Mbed TLS and its pinned TF-PSA-Crypto 1.3.0 sources together"
#endif

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct zot_tls_server {
    mbedtls_ssl_config config;
    mbedtls_x509_crt certificate;
    mbedtls_pk_context private_key;
};

struct zot_tls_session {
    mbedtls_ssl_context ssl;
    void *io_context;
    zot_tls_recv_fn receive;
    zot_tls_send_fn send;
};

static const int tracker_ciphersuites[] = {
    MBEDTLS_TLS1_3_AES_128_GCM_SHA256,
    MBEDTLS_TLS1_3_CHACHA20_POLY1305_SHA256,
    MBEDTLS_TLS1_3_AES_256_GCM_SHA384,
    MBEDTLS_TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
    MBEDTLS_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
    MBEDTLS_TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
    MBEDTLS_TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
    MBEDTLS_TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
    MBEDTLS_TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
    0
};

static const char *tracker_alpn[] = {
    "http/1.1",
    NULL
};

static void set_error(int code, char *buffer, size_t length)
{
    if (buffer == NULL || length == 0) {
        return;
    }
    if (code == 0) {
        buffer[0] = '\0';
        return;
    }
    mbedtls_strerror(code, buffer, length);
    buffer[length - 1] = '\0';
}

static int generate_server_key(
    mbedtls_pk_context *key,
    mbedtls_svc_key_id_t *key_id)
{
    psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
    psa_status_t status;
    int result;

    *key_id = MBEDTLS_SVC_KEY_ID_INIT;
    psa_set_key_type(
        &attributes,
        PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
    psa_set_key_bits(&attributes, 256);
    psa_set_key_usage_flags(
        &attributes,
        PSA_KEY_USAGE_EXPORT | PSA_KEY_USAGE_SIGN_HASH);
    psa_set_key_algorithm(&attributes, PSA_ALG_ECDSA(PSA_ALG_SHA_256));
    status = psa_generate_key(&attributes, key_id);
    psa_reset_key_attributes(&attributes);
    if (status != PSA_SUCCESS) {
        return (int) status;
    }
    result = mbedtls_pk_wrap_psa(key, *key_id);
    if (result != 0) {
        psa_destroy_key(*key_id);
        *key_id = MBEDTLS_SVC_KEY_ID_INIT;
    }
    return result;
}

static int valid_dns_hostname(const char *hostname);

static int set_identity_san(
    mbedtls_x509_san_list *san,
    const char *hostname,
    unsigned char ip_address[16])
{
    size_t ip_address_length;

    if (hostname == NULL) {
        return 0;
    }
    memset(san, 0, sizeof(*san));
    ip_address_length = mbedtls_x509_crt_parse_cn_inet_pton(
        hostname, ip_address);
    if (ip_address_length != 0) {
        san->node.type = MBEDTLS_X509_SAN_IP_ADDRESS;
        san->node.san.unstructured_name.p = ip_address;
        san->node.san.unstructured_name.len = ip_address_length;
        return 1;
    }
    if (!valid_dns_hostname(hostname)) {
        return 0;
    }
    san->node.type = MBEDTLS_X509_SAN_DNS_NAME;
    san->node.san.unstructured_name.p = (unsigned char *) hostname;
    san->node.san.unstructured_name.len = strlen(hostname);
    return 1;
}

static int valid_dns_hostname(const char *hostname)
{
    size_t i;
    size_t length;
    size_t label_length = 0;

    if (hostname == NULL) {
        return 0;
    }
    length = strlen(hostname);
    if (length == 0 || length > 253 || hostname[0] == '.' ||
        hostname[length - 1] == '.') {
        return 0;
    }
    for (i = 0; i < length; ++i) {
        unsigned char current = (unsigned char) hostname[i];
        if (current == '.') {
            if (label_length == 0 || label_length > 63 ||
                hostname[i - 1] == '-') {
                return 0;
            }
            label_length = 0;
            continue;
        }
        if (!(isalnum(current) || current == '-')) {
            return 0;
        }
        if (label_length == 0 && current == '-') {
            return 0;
        }
        ++label_length;
    }
    return label_length != 0 && label_length <= 63 &&
           hostname[length - 1] != '-';
}

static int receive_adapter(void *context, unsigned char *buffer, size_t length)
{
    zot_tls_session *session = (zot_tls_session *) context;
    ptrdiff_t result = session->receive(session->io_context, buffer, length);
    if (result < 0) {
        return MBEDTLS_ERR_NET_RECV_FAILED;
    }
    if ((size_t) result > length || result > INT32_MAX) {
        return MBEDTLS_ERR_SSL_INTERNAL_ERROR;
    }
    return (int) result;
}

static int send_adapter(void *context, const unsigned char *buffer, size_t length)
{
    zot_tls_session *session = (zot_tls_session *) context;
    ptrdiff_t result = session->send(session->io_context, buffer, length);
    if (result < 0) {
        return MBEDTLS_ERR_NET_SEND_FAILED;
    }
    if ((size_t) result > length || result > INT32_MAX) {
        return MBEDTLS_ERR_SSL_INTERNAL_ERROR;
    }
    return (int) result;
}

zot_tls_server *zot_tls_server_create(
    const char *certificate_chain_file,
    const char *private_key_file,
    int minimum_version,
    char *error_buffer,
    size_t error_buffer_length)
{
    zot_tls_server *server = NULL;
    psa_status_t status;
    int result;

    if (certificate_chain_file == NULL || private_key_file == NULL ||
        (minimum_version != ZOT_TLS_MIN_1_2 &&
         minimum_version != ZOT_TLS_MIN_1_3)) {
        set_error(MBEDTLS_ERR_SSL_BAD_INPUT_DATA, error_buffer,
                  error_buffer_length);
        return NULL;
    }

    status = psa_crypto_init();
    if (status != PSA_SUCCESS) {
        set_error(MBEDTLS_ERR_SSL_HW_ACCEL_FAILED, error_buffer,
                  error_buffer_length);
        return NULL;
    }

    server = (zot_tls_server *) calloc(1, sizeof(*server));
    if (server == NULL) {
        set_error(MBEDTLS_ERR_SSL_ALLOC_FAILED, error_buffer,
                  error_buffer_length);
        return NULL;
    }

    mbedtls_ssl_config_init(&server->config);
    mbedtls_x509_crt_init(&server->certificate);
    mbedtls_pk_init(&server->private_key);

    result = mbedtls_x509_crt_parse_file(
        &server->certificate, certificate_chain_file);
    if (result != 0) {
        goto fail;
    }
    result = mbedtls_pk_parse_keyfile(
        &server->private_key, private_key_file, NULL);
    if (result != 0) {
        goto fail;
    }
    result = mbedtls_ssl_config_defaults(
        &server->config,
        MBEDTLS_SSL_IS_SERVER,
        MBEDTLS_SSL_TRANSPORT_STREAM,
        MBEDTLS_SSL_PRESET_DEFAULT);
    if (result != 0) {
        goto fail;
    }

    if (minimum_version == ZOT_TLS_MIN_1_3) {
        mbedtls_ssl_conf_min_tls_version(
            &server->config, MBEDTLS_SSL_VERSION_TLS1_3);
    } else {
        mbedtls_ssl_conf_min_tls_version(
            &server->config, MBEDTLS_SSL_VERSION_TLS1_2);
    }
    mbedtls_ssl_conf_ciphersuites(&server->config, tracker_ciphersuites);
    mbedtls_ssl_conf_tls13_key_exchange_modes(
        &server->config, MBEDTLS_SSL_TLS1_3_KEY_EXCHANGE_MODE_EPHEMERAL);
    result = mbedtls_ssl_conf_alpn_protocols(
        &server->config, tracker_alpn);
    if (result != 0) {
        goto fail;
    }

    result = mbedtls_ssl_conf_own_cert(
        &server->config, &server->certificate, &server->private_key);
    if (result != 0) {
        goto fail;
    }

    set_error(0, error_buffer, error_buffer_length);
    return server;

fail:
    set_error(result, error_buffer, error_buffer_length);
    zot_tls_server_destroy(server);
    return NULL;
}

void zot_tls_server_destroy(zot_tls_server *server)
{
    if (server == NULL) {
        return;
    }
    mbedtls_ssl_config_free(&server->config);
    mbedtls_x509_crt_free(&server->certificate);
    mbedtls_pk_free(&server->private_key);
    free(server);
}

zot_tls_session *zot_tls_session_create(
    zot_tls_server *server,
    void *io_context,
    zot_tls_recv_fn receive,
    zot_tls_send_fn send,
    char *error_buffer,
    size_t error_buffer_length)
{
    zot_tls_session *session;
    int result;

    if (server == NULL || receive == NULL || send == NULL) {
        set_error(MBEDTLS_ERR_SSL_BAD_INPUT_DATA, error_buffer,
                  error_buffer_length);
        return NULL;
    }

    session = (zot_tls_session *) calloc(1, sizeof(*session));
    if (session == NULL) {
        set_error(MBEDTLS_ERR_SSL_ALLOC_FAILED, error_buffer,
                  error_buffer_length);
        return NULL;
    }
    mbedtls_ssl_init(&session->ssl);
    session->io_context = io_context;
    session->receive = receive;
    session->send = send;

    result = mbedtls_ssl_setup(&session->ssl, &server->config);
    if (result != 0) {
        set_error(result, error_buffer, error_buffer_length);
        zot_tls_session_destroy(session);
        return NULL;
    }
    mbedtls_ssl_set_bio(
        &session->ssl, session, send_adapter, receive_adapter, NULL);
    set_error(0, error_buffer, error_buffer_length);
    return session;
}

void zot_tls_session_destroy(zot_tls_session *session)
{
    if (session == NULL) {
        return;
    }
    mbedtls_ssl_free(&session->ssl);
    free(session);
}

int zot_tls_handshake(
    zot_tls_session *session,
    char *error_buffer,
    size_t error_buffer_length)
{
    int result;
    if (session == NULL) {
        set_error(MBEDTLS_ERR_SSL_BAD_INPUT_DATA, error_buffer,
                  error_buffer_length);
        return -1;
    }
    result = mbedtls_ssl_handshake(&session->ssl);
    set_error(result, error_buffer, error_buffer_length);
    return result;
}

ptrdiff_t zot_tls_read(
    zot_tls_session *session,
    unsigned char *buffer,
    size_t length,
    char *error_buffer,
    size_t error_buffer_length)
{
    int result;
    if (session == NULL || buffer == NULL) {
        set_error(MBEDTLS_ERR_SSL_BAD_INPUT_DATA, error_buffer,
                  error_buffer_length);
        return -1;
    }
    result = mbedtls_ssl_read(&session->ssl, buffer, length);
    if (result == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY) {
        set_error(0, error_buffer, error_buffer_length);
        return 0;
    }
    set_error(result < 0 ? result : 0, error_buffer, error_buffer_length);
    return result;
}

ptrdiff_t zot_tls_write(
    zot_tls_session *session,
    const unsigned char *buffer,
    size_t length,
    char *error_buffer,
    size_t error_buffer_length)
{
    int result;
    if (session == NULL || buffer == NULL) {
        set_error(MBEDTLS_ERR_SSL_BAD_INPUT_DATA, error_buffer,
                  error_buffer_length);
        return -1;
    }
    result = mbedtls_ssl_write(&session->ssl, buffer, length);
    set_error(result < 0 ? result : 0, error_buffer, error_buffer_length);
    return result;
}

int zot_tls_close_notify(zot_tls_session *session)
{
    if (session == NULL) {
        return -1;
    }
    return mbedtls_ssl_close_notify(&session->ssl);
}

const char *zot_tls_version(void)
{
    return MBEDTLS_VERSION_STRING_FULL;
}

ptrdiff_t zot_tls_certificate_inspect(
    const char *certificate_file,
    char *output,
    size_t output_length,
    char *error_buffer,
    size_t error_buffer_length)
{
    mbedtls_x509_crt certificate;
    int result;
    int written;

    if (certificate_file == NULL || output == NULL || output_length == 0) {
        set_error(MBEDTLS_ERR_SSL_BAD_INPUT_DATA, error_buffer,
                  error_buffer_length);
        return -1;
    }
    output[0] = '\0';
    if (psa_crypto_init() != PSA_SUCCESS) {
        set_error(MBEDTLS_ERR_SSL_HW_ACCEL_FAILED, error_buffer,
                  error_buffer_length);
        return -1;
    }
    mbedtls_x509_crt_init(&certificate);
    result = mbedtls_x509_crt_parse_file(&certificate, certificate_file);
    if (result != 0) {
        set_error(result, error_buffer, error_buffer_length);
        mbedtls_x509_crt_free(&certificate);
        return -1;
    }
    written = mbedtls_x509_crt_info(
        output, output_length, "", &certificate);
    mbedtls_x509_crt_free(&certificate);
    if (written < 0 && output[0] != '\0') {
        /*
         * Opaque PSA-backed public keys can make the optional key-size line
         * unavailable even though parsing and TLS use are valid. Preserve the
         * complete metadata written before that optional line.
         */
        written = (int) strlen(output);
    }
    if (written < 0 || (size_t) written >= output_length) {
        set_error(MBEDTLS_ERR_SSL_BUFFER_TOO_SMALL, error_buffer,
                  error_buffer_length);
        return -1;
    }
    set_error(0, error_buffer, error_buffer_length);
    return written;
}

int zot_tls_generate_csr(
    const char *hostname,
    unsigned char *csr_output,
    size_t csr_output_length,
    unsigned char *key_output,
    size_t key_output_length,
    char *error_buffer,
    size_t error_buffer_length)
{
    mbedtls_pk_context key;
    mbedtls_x509write_csr request;
    mbedtls_x509_san_list san;
    mbedtls_svc_key_id_t key_id = MBEDTLS_SVC_KEY_ID_INIT;
    unsigned char ip_address[16];
    char subject[257];
    int result = MBEDTLS_ERR_X509_BAD_INPUT_DATA;

    if (!set_identity_san(&san, hostname, ip_address) || csr_output == NULL ||
        csr_output_length == 0 || key_output == NULL ||
        key_output_length == 0) {
        set_error(result, error_buffer, error_buffer_length);
        return result;
    }
    if (snprintf(subject, sizeof(subject), "CN=%s", hostname) < 0) {
        set_error(result, error_buffer, error_buffer_length);
        return result;
    }
    memset(csr_output, 0, csr_output_length);
    memset(key_output, 0, key_output_length);
    mbedtls_pk_init(&key);
    mbedtls_x509write_csr_init(&request);

    if (psa_crypto_init() != PSA_SUCCESS) {
        result = MBEDTLS_ERR_SSL_HW_ACCEL_FAILED;
        goto cleanup;
    }
    result = generate_server_key(&key, &key_id);
    if (result != 0) {
        goto cleanup;
    }
    mbedtls_x509write_csr_set_md_alg(&request, MBEDTLS_MD_SHA256);
    mbedtls_x509write_csr_set_key(&request, &key);
    result = mbedtls_x509write_csr_set_subject_name(&request, subject);
    if (result != 0) {
        goto cleanup;
    }
    result = mbedtls_x509write_csr_set_key_usage(
        &request, MBEDTLS_X509_KU_DIGITAL_SIGNATURE);
    if (result != 0) {
        goto cleanup;
    }
    result = mbedtls_x509write_csr_set_subject_alternative_name(
        &request, &san);
    if (result != 0) {
        goto cleanup;
    }
    result = mbedtls_pk_write_key_pem(&key, key_output, key_output_length);
    if (result != 0) {
        goto cleanup;
    }
    result = mbedtls_x509write_csr_pem(
        &request, csr_output, csr_output_length);

cleanup:
    mbedtls_x509write_csr_free(&request);
    mbedtls_pk_free(&key);
    psa_destroy_key(key_id);
    set_error(result, error_buffer, error_buffer_length);
    return result;
}

int zot_tls_generate_self_signed(
    const char *hostname,
    const char *not_before,
    const char *not_after,
    unsigned char *certificate_output,
    size_t certificate_output_length,
    unsigned char *key_output,
    size_t key_output_length,
    char *error_buffer,
    size_t error_buffer_length)
{
    mbedtls_pk_context key;
    mbedtls_x509write_cert certificate;
    mbedtls_x509_san_list san;
    mbedtls_asn1_sequence server_auth;
    mbedtls_svc_key_id_t key_id = MBEDTLS_SVC_KEY_ID_INIT;
    unsigned char ip_address[16];
    unsigned char serial[16];
    char subject[257];
    int result = MBEDTLS_ERR_X509_BAD_INPUT_DATA;

    if (!set_identity_san(&san, hostname, ip_address) ||
        not_before == NULL ||
        not_after == NULL || certificate_output == NULL ||
        certificate_output_length == 0 || key_output == NULL ||
        key_output_length == 0) {
        set_error(result, error_buffer, error_buffer_length);
        return result;
    }
    if (snprintf(subject, sizeof(subject), "CN=%s", hostname) < 0) {
        set_error(result, error_buffer, error_buffer_length);
        return result;
    }
    memset(certificate_output, 0, certificate_output_length);
    memset(key_output, 0, key_output_length);
    memset(&server_auth, 0, sizeof(server_auth));
    mbedtls_pk_init(&key);
    mbedtls_x509write_crt_init(&certificate);

    if (psa_crypto_init() != PSA_SUCCESS) {
        result = MBEDTLS_ERR_SSL_HW_ACCEL_FAILED;
        goto cleanup;
    }
    result = generate_server_key(&key, &key_id);
    if (result != 0) {
        goto cleanup;
    }
    if (psa_generate_random(serial, sizeof(serial)) != PSA_SUCCESS) {
        result = MBEDTLS_ERR_SSL_HW_ACCEL_FAILED;
        goto cleanup;
    }
    serial[0] &= 0x7f;
    serial[0] |= 0x01;

    mbedtls_x509write_crt_set_version(
        &certificate, MBEDTLS_X509_CRT_VERSION_3);
    mbedtls_x509write_crt_set_md_alg(&certificate, MBEDTLS_MD_SHA256);
    mbedtls_x509write_crt_set_subject_key(&certificate, &key);
    mbedtls_x509write_crt_set_issuer_key(&certificate, &key);
    result = mbedtls_x509write_crt_set_serial_raw(
        &certificate, serial, sizeof(serial));
    if (result != 0) {
        goto cleanup;
    }
    result = mbedtls_x509write_crt_set_validity(
        &certificate, not_before, not_after);
    if (result != 0) {
        goto cleanup;
    }
    result = mbedtls_x509write_crt_set_subject_name(&certificate, subject);
    if (result != 0) {
        goto cleanup;
    }
    result = mbedtls_x509write_crt_set_issuer_name(&certificate, subject);
    if (result != 0) {
        goto cleanup;
    }
    result = mbedtls_x509write_crt_set_basic_constraints(
        &certificate, 0, 0);
    if (result != 0) {
        goto cleanup;
    }
    result = mbedtls_x509write_crt_set_key_usage(
        &certificate, MBEDTLS_X509_KU_DIGITAL_SIGNATURE);
    if (result != 0) {
        goto cleanup;
    }
    server_auth.buf.tag = MBEDTLS_ASN1_OID;
    server_auth.buf.p = (unsigned char *) MBEDTLS_OID_SERVER_AUTH;
    server_auth.buf.len = MBEDTLS_OID_SIZE(MBEDTLS_OID_SERVER_AUTH);
    result = mbedtls_x509write_crt_set_ext_key_usage(
        &certificate, &server_auth);
    if (result != 0) {
        goto cleanup;
    }
    result = mbedtls_x509write_crt_set_subject_alternative_name(
        &certificate, &san);
    if (result != 0) {
        goto cleanup;
    }
    result = mbedtls_pk_write_key_pem(&key, key_output, key_output_length);
    if (result != 0) {
        goto cleanup;
    }
    result = mbedtls_x509write_crt_pem(
        &certificate, certificate_output, certificate_output_length);

cleanup:
    mbedtls_x509write_crt_free(&certificate);
    mbedtls_pk_free(&key);
    psa_destroy_key(key_id);
    set_error(result, error_buffer, error_buffer_length);
    return result;
}
