#include "detector.h"
#include <dirent.h>
#include <fcntl.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define SAMPLE_SIZE (1024 * 1024)   /* 1 MiB */

double shannon_entropy(const uint8_t *buf, size_t len) {
    if (buf == NULL || len == 0) return 0.0;

    size_t counts[256] = {0};
    for (size_t i = 0; i < len; i++)
        counts[buf[i]]++;

    double h = 0.0;
    for (int i = 0; i < 256; i++) {
        if (counts[i] == 0) continue;           /* تفادي log2(0) */
        double p = (double)counts[i] / (double)len;
        h -= p * log2(p);
    }
    return h;
}

int looks_encrypted(const char *path, double threshold) {
    if (path == NULL) return -1;

    struct stat st;
    if (lstat(path, &st) != 0) return -1;       /* مش موجود */
    if (!S_ISREG(st.st_mode)) return -1;        /* symlink أو directory */

    int fd = open(path, O_RDONLY | O_NOFOLLOW);
    if (fd < 0) return -1;

    uint8_t *buf = malloc(SAMPLE_SIZE);
    if (buf == NULL) { close(fd); return -1; }

    size_t total = 0;
    while (total < SAMPLE_SIZE) {
        ssize_t n = read(fd, buf + total, SAMPLE_SIZE - total);
        if (n < 0) { free(buf); close(fd); return -1; }
        if (n == 0) break;                      /* خلص الملف */
        total += (size_t)n;
    }
    close(fd);

    int result = 0;                             /* الملف الفاضي = 0 */
    if (total > 0)
        result = (shannon_entropy(buf, total) >= threshold) ? 1 : 0;

    free(buf);
    return result;
}

size_t scan_dir(const char *dir, double threshold,
                char **flagged, size_t max) {
    if (dir == NULL || flagged == NULL || max == 0) return 0;

    DIR *d = opendir(dir);
    if (d == NULL) return 0;

    size_t count = 0;
    struct dirent *e;
    while (count < max && (e = readdir(d)) != NULL) {
        if (strcmp(e->d_name, ".") == 0 || strcmp(e->d_name, "..") == 0)
            continue;

        size_t plen = strlen(dir) + 1 + strlen(e->d_name) + 1;
        char *path = malloc(plen);
        if (path == NULL) break;
        snprintf(path, plen, "%s/%s", dir, e->d_name);

        if (looks_encrypted(path, threshold) == 1)
            flagged[count++] = path;            /* الـcaller هو اللي بيعمل free */
        else
            free(path);
    }
    closedir(d);
    return count;
}
