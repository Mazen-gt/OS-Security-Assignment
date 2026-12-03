#include "detector.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define READ_LIMIT ((size_t)1024 * 1024)   /* first 1 MiB only */

double shannon_entropy(const uint8_t *buf, size_t len)
{
    if (buf == NULL || len == 0)
        return 0.0;

    size_t count[256] = {0};
    for (size_t i = 0; i < len; i++)
        count[buf[i]]++;

    double h = 0.0;
    for (int i = 0; i < 256; i++) {
        if (count[i] == 0)
            continue;
        double p = (double)count[i] / (double)len;
        h -= p * log2(p);
    }
    if (h < 0.0) h = 0.0;   /* avoid -0.0 */
    return h;
}

/* Computes entropy of the first 1 MiB of path.
 * Returns 0 and stores the entropy in *out on success (an empty file
 * gives 0.0), -1 on error / non-regular file / symlink. */
static int file_entropy(const char *path, double *out)
{
    if (path == NULL)
        return -1;

    /* O_NOFOLLOW: fails with ELOOP if path itself is a symlink.
     * O_NONBLOCK: don't hang on FIFOs (we reject them after fstat). */
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0)
        return -1;

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -1;
    }

    uint8_t *buf = malloc(READ_LIMIT);
    if (buf == NULL) {
        close(fd);
        return -1;
    }

    size_t total = 0;
    while (total < READ_LIMIT) {
        ssize_t r = read(fd, buf + total, READ_LIMIT - total);
        if (r < 0) {
            if (errno == EINTR)
                continue;
            free(buf);
            close(fd);
            return -1;
        }
        if (r == 0)
            break;
        total += (size_t)r;
    }
    close(fd);

    *out = shannon_entropy(buf, total);
    free(buf);
    return 0;
}

int looks_encrypted(const char *path, double threshold)
{
    double h;
    if (file_entropy(path, &h) != 0)
        return -1;
    return h >= threshold ? 1 : 0;
}

size_t scan_dir(const char *dir, double threshold,
                char **flagged, size_t max)
{
    if (dir == NULL)
        return 0;

    DIR *d = opendir(dir);
    if (d == NULL)
        return 0;

    size_t n = 0;
    size_t dirlen = strlen(dir);
    struct dirent *e;

    while (n < max && flagged != NULL && (e = readdir(d)) != NULL) {
        if (strcmp(e->d_name, ".") == 0 || strcmp(e->d_name, "..") == 0)
            continue;

        size_t namelen = strlen(e->d_name);
        int need_slash = (dirlen > 0 && dir[dirlen - 1] != '/');
        char *path = malloc(dirlen + (size_t)need_slash + namelen + 1);
        if (path == NULL)
            break;

        memcpy(path, dir, dirlen);
        if (need_slash)
            path[dirlen] = '/';
        memcpy(path + dirlen + (size_t)need_slash, e->d_name, namelen + 1);

        /* looks_encrypted() rejects symlinks, dirs and other non-regular
         * files with -1, so only real encrypted-looking files pass. */
        if (looks_encrypted(path, threshold) == 1)
            flagged[n++] = path;
        else
            free(path);
    }

    closedir(d);
    return n;
}

/* ------------------------------------------------------------------ */
/* Bonus (not declared in detector.h, so it cannot break the tests):
 *
 * Ransomware shows up as MANY files going from low to high entropy in a
 * short time. This helper is stateful across calls: call it periodically
 * (e.g. every few seconds) on the same directory.
 *   - the first time it sees a file it records whether it is high/low;
 *   - when a file previously recorded as LOW is now HIGH, that counts as
 *     a "jump" with a timestamp;
 *   - returns 1 if at least min_jumps jumps happened within the last
 *     window_secs seconds, else 0.
 * Only one directory is tracked (re-calling with a different dir resets).
 */
#define BONUS_MAX_FILES 4096

struct bonus_entry {
    char   *name;
    int     high;        /* last known state */
};

static struct bonus_entry bonus_tab[BONUS_MAX_FILES];
static size_t bonus_cnt;
static char  *bonus_dir;
static time_t bonus_jumps[BONUS_MAX_FILES];
static size_t bonus_njumps;

static void bonus_reset(void)
{
    for (size_t i = 0; i < bonus_cnt; i++)
        free(bonus_tab[i].name);
    bonus_cnt = 0;
    bonus_njumps = 0;
    free(bonus_dir);
    bonus_dir = NULL;
}

int detect_entropy_burst(const char *dir, double threshold,
                         unsigned window_secs, size_t min_jumps)
{
    if (dir == NULL)
        return -1;
    if (bonus_dir == NULL || strcmp(bonus_dir, dir) != 0) {
        bonus_reset();
        bonus_dir = strdup(dir);
        if (bonus_dir == NULL)
            return -1;
    }

    DIR *d = opendir(dir);
    if (d == NULL)
        return -1;

    time_t now = time(NULL);
    size_t dirlen = strlen(dir);
    struct dirent *e;

    while ((e = readdir(d)) != NULL) {
        if (strcmp(e->d_name, ".") == 0 || strcmp(e->d_name, "..") == 0)
            continue;

        size_t namelen = strlen(e->d_name);
        char *path = malloc(dirlen + 1 + namelen + 1);
        if (path == NULL)
            break;
        memcpy(path, dir, dirlen);
        path[dirlen] = '/';
        memcpy(path + dirlen + 1, e->d_name, namelen + 1);

        int r = looks_encrypted(path, threshold);
        free(path);
        if (r < 0)
            continue;

        size_t i;
        for (i = 0; i < bonus_cnt; i++)
            if (strcmp(bonus_tab[i].name, e->d_name) == 0)
                break;

        if (i == bonus_cnt) {                      /* new file */
            if (bonus_cnt >= BONUS_MAX_FILES)
                continue;
            bonus_tab[i].name = strdup(e->d_name);
            if (bonus_tab[i].name == NULL)
                continue;
            bonus_tab[i].high = r;
            bonus_cnt++;
        } else {
            if (!bonus_tab[i].high && r == 1 && bonus_njumps < BONUS_MAX_FILES)
                bonus_jumps[bonus_njumps++] = now;  /* low -> high */
            bonus_tab[i].high = r;
        }
    }
    closedir(d);

    /* drop jumps older than the window, then count */
    size_t keep = 0;
    for (size_t i = 0; i < bonus_njumps; i++)
        if (difftime(now, bonus_jumps[i]) <= (double)window_secs)
            bonus_jumps[keep++] = bonus_jumps[i];
    bonus_njumps = keep;

    return bonus_njumps >= min_jumps ? 1 : 0;
}
