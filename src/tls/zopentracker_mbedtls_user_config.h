#ifndef ZOPENTRACKER_MBEDTLS_USER_CONFIG_H
#define ZOPENTRACKER_MBEDTLS_USER_CONFIG_H

/*
 * ZOpenTracker is a stream-TLS server. Remove client, DTLS, diagnostics,
 * resumption and legacy renegotiation facilities enabled by Mbed TLS's
 * general-purpose default profile. Certificate-authoring support remains
 * enabled for the deliberately narrow `zopentracker tls` lifecycle commands.
 */
#undef MBEDTLS_DEBUG_C
#undef MBEDTLS_NET_C
#undef MBEDTLS_TIMING_C

#undef MBEDTLS_SSL_CLI_C
#undef MBEDTLS_SSL_PROTO_DTLS
#undef MBEDTLS_SSL_COOKIE_C
#undef MBEDTLS_SSL_CACHE_C
#undef MBEDTLS_SSL_TICKET_C
#undef MBEDTLS_SSL_SESSION_TICKETS
#undef MBEDTLS_SSL_RENEGOTIATION
#undef MBEDTLS_SSL_DTLS_ANTI_REPLAY
#undef MBEDTLS_SSL_DTLS_CLIENT_PORT_REUSE
#undef MBEDTLS_SSL_DTLS_CONNECTION_ID
#undef MBEDTLS_SSL_DTLS_HELLO_VERIFY
#undef MBEDTLS_SSL_TLS1_3_KEY_EXCHANGE_MODE_PSK_ENABLED
#undef MBEDTLS_SSL_TLS1_3_KEY_EXCHANGE_MODE_PSK_EPHEMERAL_ENABLED

/* -Dtls12=false: TLS 1.3-only Mbed TLS builds. */
#if defined(ZOT_TLS_NO_TLS12)
#undef MBEDTLS_SSL_PROTO_TLS1_2
#undef MBEDTLS_SSL_ENCRYPT_THEN_MAC
#undef MBEDTLS_SSL_EXTENDED_MASTER_SECRET
#endif

#undef MBEDTLS_PKCS7_C
#undef MBEDTLS_X509_CRL_PARSE_C
#undef MBEDTLS_X509_CSR_PARSE_C

#undef MBEDTLS_HMAC_DRBG_C
#undef MBEDTLS_LMS_C
#undef MBEDTLS_NIST_KW_C
#undef MBEDTLS_PKCS5_C
#undef MBEDTLS_PSA_CRYPTO_STORAGE_C
#undef MBEDTLS_PSA_ITS_FILE_C
#undef MBEDTLS_SELF_TEST
#undef MBEDTLS_VERSION_C
#undef MBEDTLS_VERSION_FEATURES

#endif
