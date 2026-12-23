/* ZOpenTracker embedded profile: C ABI.
 *
 * Link libzopentracker.a (built with `zig build -Dprofile=embedded`, which
 * never contains the WebUI assets) plus libc and pthread; on Windows also
 * ws2_32, bcrypt and advapi32.
 *
 * zt_host_run() serves one configuration file on the calling thread until
 * zt_host_stop() or an authenticated POST /admin/v1/shutdown. Management
 * requests run in-process through zt_host_manage(); no management socket is
 * opened unless the configuration enables "admin" or remote "management".
 * Only one service may run per process.
 */
#ifndef ZOPENTRACKER_H
#define ZOPENTRACKER_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Release version of this header. A library is ABI-compatible with this
 * header when zt_version() has the same MAJOR and, while MAJOR is 0, the
 * same MINOR (docs/releasing.md, "Embedded library"). The build fails when
 * these macros differ from build.zig.zon. */
#define ZT_VERSION_MAJOR 0
#define ZT_VERSION_MINOR 4
#define ZT_VERSION_PATCH 0
#define ZT_VERSION_STRING "0.4.0"

typedef struct zt_host zt_host;

/* The library's full semantic version, e.g. "0.3.0" or
 * "0.3.0-dev.4+g1a2b3c4d5e6f" (static storage, never NULL). */
const char *zt_version(void);

enum zt_status {
    ZT_OK = 0,
    ZT_ERROR_INVALID_ARGUMENT = -1,
    ZT_ERROR_OUT_OF_MEMORY = -2,
    ZT_ERROR_NOT_RUNNING = -3,
    ZT_ERROR_BUFFER_TOO_SMALL = -4, /* *out_len holds the required size */
    ZT_ERROR_TIMEOUT = -5,
    ZT_ERROR_SERVICE = -6,
    ZT_ERROR_TOO_LATE = -7
};

/* Optional. Lets Mbed TLS take its memory from the library's allocator, not
 * from libc, in the whole process. Call it first of all, and only if nothing
 * in the process has used Mbed TLS yet. Useful in static musl programs, whose
 * libc lets memory grow with each TLS connection. No effect with OpenSSL.
 *
 * Returns ZT_ERROR_TOO_LATE, and changes nothing, if psa_crypto_init() has
 * run. It cannot notice Mbed TLS memory from before that, or allocator
 * functions that the host installed itself. Calling it again returns ZT_OK. */
int zt_use_own_tls_memory(void);

/* Creates a new, empty data_dir: durable store, first administrator and a
 * zopentracker.json serving a loopback plaintext tracker on tracker_port
 * (TCP and UDP, nonzero) with no management listener. Writes the one-time administrator token
 * (64 hex characters + NUL) to token_out. admin_name may be NULL ("admin").
 * Edit the configuration before zt_host_run() to choose ports or TLS. */
int zt_initialize(const char *data_dir, const char *admin_name,
                  uint16_t tracker_port, char token_out[65]);

/* Returns NULL when memory is exhausted. */
zt_host *zt_host_create(void);
/* Only after zt_host_run() has returned (or was never called). */
void zt_host_destroy(zt_host *host);

/* Blocks while serving. Returns ZT_OK after a graceful stop. */
int zt_host_run(zt_host *host, const char *config_path);
/* Waits until all listeners and workers have started. */
int zt_host_wait_ready(zt_host *host, uint32_t timeout_ms);
/* Requests a bounded graceful shutdown; zt_host_run() then returns. */
void zt_host_stop(zt_host *host);

/* Executes one management API request in-process.
 *   method: "GET" or "POST"
 *   path: a route such as "users" or "/admin/v1/users?limit=10"
 *   token: the 64-hex administrator token
 *   idempotency_key: required for POST, NULL for GET
 *   body/body_len: JSON for POST ("{}" when body_len is 0)
 * On ZT_OK, out[0..*out_len] holds the response body (not NUL-terminated)
 * and *http_status the HTTP status (200, 201, 400, 401, 409, ...). After
 * ZT_ERROR_BUFFER_TOO_SMALL, repeat the identical call with *out_len bytes: a
 * POST is not executed again, and one-time secrets are not lost. Only the
 * latest such response is kept. */
int zt_host_manage(zt_host *host, const char *method, const char *path,
                   const char *token, const char *idempotency_key,
                   const char *body, size_t body_len, char *out,
                   size_t out_capacity, size_t *out_len, int *http_status);

#ifdef __cplusplus
}
#endif

#endif /* ZOPENTRACKER_H */
