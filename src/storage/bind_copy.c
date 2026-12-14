// SQLite uses (sqlite3_destructor_type)-1 as a sentinel, not a callable
// pointer. Keep it in C since Zig requires aligned function pointers on ARM.
#include "sqlite3.h"

int zot_bind_text(sqlite3_stmt *s, int i, const char *p, int n) {
    return sqlite3_bind_text(s, i, p, n, SQLITE_TRANSIENT);
}

int zot_bind_blob(sqlite3_stmt *s, int i, const void *p, int n) {
    return sqlite3_bind_blob(s, i, p, n, SQLITE_TRANSIENT);
}
