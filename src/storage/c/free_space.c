/* Free space of the drive that holds a folder. The structures behind this
 * differ between systems, so C reads them. */
#include <stdint.h>

#if defined(_WIN32)
#include <windows.h>

/* Returns 0 on success. */
int zot_free_space(const wchar_t *folder, uint64_t *bytes) {
  ULARGE_INTEGER available;
  if (!GetDiskFreeSpaceExW(folder, &available, NULL, NULL))
    return 1;
  *bytes = available.QuadPart;
  return 0;
}
#else
#include <sys/statvfs.h>

int zot_free_space(const char *folder, uint64_t *bytes) {
  struct statvfs drive;
  if (statvfs(folder, &drive) != 0)
    return 1;
  *bytes = (uint64_t)drive.f_bavail * drive.f_frsize;
  return 0;
}
#endif
