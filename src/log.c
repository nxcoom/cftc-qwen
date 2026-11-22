#include "log.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

/* Match cloudflared's lumberjack defaults: 1 MiB, five timestamped backups,
 * no compression/age limit, append across restarts, and stderr plus JSON file. */
#define LOG_LIMIT (1024 * 1024)
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static char *log_path;
static FILE *log_file;
static size_t log_bytes;
static int min_level = 1;

static int severity(const char *level) {
    if (!strcmp(level, "debug")) return 0;
    if (!strcmp(level, "info")) return 1;
    if (!strcmp(level, "warn")) return 2;
    if (!strcmp(level, "error")) return 3;
    return -1;
}

static int mkdir_all(const char *directory) {
    char *p = strdup(directory);
    if (!p) return -1;
    int result = 0;
    for (char *s = p + 1;; s++) {
        if (*s != '/' && *s) continue;
        char saved = *s;
        *s = 0;
        if (*p && mkdir(p, 0744) != 0 && errno != EEXIST) result = -1;
        *s = saved;
        if (result || !saved) break;
    }
    free(p);
    return result;
}

static int backup_filter(const struct dirent *entry) {
    const char *n = entry->d_name;
    /* cloudflared-2006-01-02T15-04-05.000.log */
    return strlen(n) == 39 && !strncmp(n, "cloudflared-", 12) &&
           !strcmp(n + 35, ".log");
}

static void prune_backups(void) {
    char *dir = strdup(log_path);
    if (!dir) return;
    char *slash = strrchr(dir, '/');
    if (slash) *slash = 0;
    struct dirent **entries = NULL;
    int n = scandir(*dir ? dir : "/", &entries, backup_filter, alphasort);
    for (int i = 0; i < n; i++) {
        if (i < n - 5) {
            size_t cap = strlen(dir) + strlen(entries[i]->d_name) + 2;
            char *path = malloc(cap);
            if (path) {
                snprintf(path, cap, "%s/%s", dir, entries[i]->d_name);
                unlink(path);
                free(path);
            }
        }
        free(entries[i]);
    }
    free(entries);
    free(dir);
}

static int open_log(void) {
    int fd = open(log_path, O_CREAT | O_APPEND | O_WRONLY | O_CLOEXEC, 0644);
    if (fd < 0) return -1;
    struct stat st;
    if (fstat(fd, &st) != 0 || !(log_file = fdopen(fd, "a"))) {
        close(fd);
        return -1;
    }
    log_bytes = (size_t)st.st_size;
    setvbuf(log_file, NULL, _IONBF, 0);
    return 0;
}

int log_init(const char *directory, const char *level) {
    int value = severity(level ? level : "info");
    if (value < 0) return -1;
    min_level = value;
    if (!directory || !*directory) return 0;
    size_t cap = strlen(directory) + sizeof("/cloudflared.log");
    log_path = malloc(cap);
    if (!log_path) return -1;
    snprintf(log_path, cap, "%s/cloudflared.log", directory);
    if (mkdir_all(directory) != 0 || open_log() != 0) {
        fprintf(stderr, "Falling back to stderr: cannot open log directory %s: %s\n",
                directory, strerror(errno));
        free(log_path);
        log_path = NULL;
        return 0;
    }
    prune_backups();
    return 0;
}

static int rotate_log(void) {
    char *backup = malloc(strlen(log_path) + 40);
    if (!backup) return -1;
    struct timeval tv;
    gettimeofday(&tv, NULL);
    /* Preserve every backup even if two rotations happen in the same ms. */
    for (;;) {
        struct tm tm;
        time_t seconds = tv.tv_sec;
        gmtime_r(&seconds, &tm);
        char stamp[32];
        strftime(stamp, sizeof(stamp), "%Y-%m-%dT%H-%M-%S", &tm);
        const char *slash = strrchr(log_path, '/');
        size_t dirlen = slash ? (size_t)(slash - log_path + 1) : 0;
        snprintf(backup, strlen(log_path) + 40, "%.*scloudflared-%s.%03ld.log",
                 (int)dirlen, log_path, stamp, (long)tv.tv_usec / 1000);
        if (access(backup, F_OK) != 0) break;
        tv.tv_usec += 1000;
        if (tv.tv_usec >= 1000000) { tv.tv_sec++; tv.tv_usec -= 1000000; }
    }
    if (rename(log_path, backup) != 0) { free(backup); return -1; }
    fclose(log_file);
    log_file = NULL;
    free(backup);
    int result = open_log();
    prune_backups();
    return result;
}

void log_message(const char *level, const char *format, ...) {
    if (severity(level) < min_level) return;
    char message[8192], json[6 * sizeof(message) + 128];
    va_list ap;
    va_start(ap, format);
    vsnprintf(message, sizeof(message), format, ap);
    va_end(ap);
    size_t len = strlen(message);
    while (len && (message[len - 1] == '\n' || message[len - 1] == '\r')) message[--len] = 0;
    time_t now = time(NULL);
    struct tm tm;
    gmtime_r(&now, &tm);
    char stamp[32];
    strftime(stamp, sizeof(stamp), "%Y-%m-%dT%H:%M:%SZ", &tm);
    size_t p = (size_t)snprintf(json, sizeof(json), "{\"level\":\"%s\",\"time\":\"%s\",\"message\":\"", level, stamp);
    for (size_t i = 0; i < len; i++) {
        unsigned char ch = (unsigned char)message[i];
        if (ch == '"' || ch == '\\') { json[p++] = '\\'; json[p++] = (char)ch; }
        else if (ch < 32) p += (size_t)snprintf(json + p, sizeof(json) - p, "\\u%04x", ch);
        else json[p++] = (char)ch;
    }
    memcpy(json + p, "\"}\n", 3);
    p += 3;
    pthread_mutex_lock(&lock);
    fprintf(stderr, "%s %s %s\n", stamp, level, message);
    if (log_file && (log_bytes + p <= LOG_LIMIT || rotate_log() == 0)) {
        log_bytes += fwrite(json, 1, p, log_file);
    }
    pthread_mutex_unlock(&lock);
}

void log_close(void) {
    pthread_mutex_lock(&lock);
    if (log_file) fclose(log_file);
    log_file = NULL;
    free(log_path);
    log_path = NULL;
    pthread_mutex_unlock(&lock);
}
