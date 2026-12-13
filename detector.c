#include "detector.h"
#include <dirent.h>
#include <fcntl.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define SAMPLE_SIZE (1024 * 1024)

double shannon_entropy(const uint8_t *buf, size_t len) {
    if (buf == NULL || len == 0) return 0.0;
    size_t counts[256] = {0};
    for (size_t i = 0; i < len; i++) counts[buf[i]]++;
    double h = 0.0;
    for (int i = 0; i < 256; i++) {
        if (counts[i] == 0) continue;
        double p = (double)counts[i] / (double)len;
        h -= p * log2(p);
    }
    return h;
}

/* helper: بترجّع entropy وعدد الـbytes اللي اتقرت. 0 = تمام، -1 = error */
static int read_entropy(const char *path, double *entropy, size_t *nbytes) {
    if (path == NULL) return -1;
    struct stat st;
    if (lstat(path, &st) != 0) return -1;
    if (!S_ISREG(st.st_mode)) return -1;
    int fd = open(path, O_RDONLY | O_NOFOLLOW);
    if (fd < 0) return -1;
    uint8_t *buf = malloc(SAMPLE_SIZE);
    if (buf == NULL) { close(fd); return -1; }
    size_t total = 0;
    while (total < SAMPLE_SIZE) {
        ssize_t n = read(fd, buf + total, SAMPLE_SIZE - total);
        if (n < 0) { free(buf); close(fd); return -1; }
        if (n == 0) break;
        total += (size_t)n;
    }
    close(fd);
    *entropy = shannon_entropy(buf, total);
    *nbytes = total;
    free(buf);
    return 0;
}

int looks_encrypted(const char *path, double threshold) {
    double h;
    size_t n;
    if (read_entropy(path, &h, &n) != 0) return -1;
    if (n == 0) return 0;                 /* الملف الفاضي */
    return (h >= threshold) ? 1 : 0;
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
            flagged[count++] = path;
        else
            free(path);
    }
    closedir(d);
    return count;
}

/* ================= BONUS ================= */

typedef struct { char *path; double entropy; } file_snap;
typedef struct { file_snap *items; size_t count; time_t taken_at; } dir_snap;

static void snap_free(dir_snap *s) {
    for (size_t i = 0; i < s->count; i++) free(s->items[i].path);
    free(s->items);
    s->items = NULL;
    s->count = 0;
}

static int snap_take(const char *dir, dir_snap *out) {
    out->items = NULL;
    out->count = 0;
    out->taken_at = time(NULL);
    DIR *d = opendir(dir);
    if (d == NULL) return -1;
    size_t cap = 0;
    struct dirent *e;
    while ((e = readdir(d)) != NULL) {
        if (strcmp(e->d_name, ".") == 0 || strcmp(e->d_name, "..") == 0)
            continue;
        size_t plen = strlen(dir) + 1 + strlen(e->d_name) + 1;
        char *path = malloc(plen);
        if (path == NULL) break;
        snprintf(path, plen, "%s/%s", dir, e->d_name);
        double h;
        size_t n;
        if (read_entropy(path, &h, &n) != 0) { free(path); continue; }
        if (out->count == cap) {
            size_t ncap = cap ? cap * 2 : 16;
            file_snap *tmp = realloc(out->items, ncap * sizeof *tmp);
            if (tmp == NULL) { free(path); break; }
            out->items = tmp;
            cap = ncap;
        }
        out->items[out->count].path = path;
        out->items[out->count].entropy = h;
        out->count++;
    }
    closedir(d);
    return 0;
}

static int compare_snaps(const dir_snap *before, const dir_snap *after,
                         double low, double high,
                         size_t min_files, double window_sec) {
    if (difftime(after->taken_at, before->taken_at) > window_sec) return 0;
    size_t jumps = 0;
    for (size_t i = 0; i < after->count; i++) {
        for (size_t j = 0; j < before->count; j++) {
            if (strcmp(after->items[i].path, before->items[j].path) == 0) {
                if (before->items[j].entropy < low &&
                    after->items[i].entropy >= high)
                    jumps++;
                break;
            }
        }
    }
    return jumps >= min_files;
}

static dir_snap g_prev = {NULL, 0, 0};
static char *g_prev_dir = NULL;

/* 1 = في burst مشبوه، 0 = لأ، -1 = error.
 * أول استدعاء للفولدر بيسجّل baseline بس. */
int burst_check(const char *dir, double low, double high,
                size_t min_files, double window_sec) {
    if (dir == NULL) return -1;
    dir_snap now;
    if (snap_take(dir, &now) != 0) return -1;
    int alarm = 0;
    int same_dir = (g_prev_dir != NULL && strcmp(g_prev_dir, dir) == 0);
    if (same_dir)
        alarm = compare_snaps(&g_prev, &now, low, high, min_files, window_sec);
    snap_free(&g_prev);
    g_prev = now;
    if (!same_dir) {
        free(g_prev_dir);
        g_prev_dir = strdup(dir);
    }
    return alarm;
}
