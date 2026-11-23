/* log.c - leveled logging with timestamps, to stderr and optionally a file */
#include "common.h"
#include "log.h"

#include <stdio.h>
#include <stdarg.h>
#include <string.h>
#include <strings.h>
#include <sys/time.h>

static int g_level = LOG_INFO;
static FILE *g_file;

static const char *names[] = { "ERROR", "WARN", "INFO", "DEBUG" };

int log_init(int level, const char *file)
{
    g_level = level;
    if (file && *file) {
        g_file = fopen(file, "a");
        if (!g_file)
            return -1;
        setvbuf(g_file, NULL, _IOLBF, 0);
    }
    return 0;
}

void log_set_level(int level) { g_level = level; }
int log_get_level(void) { return g_level; }

int log_level_parse(const char *s)
{
    for (int i = 0; i < 4; i++)
        if (strcasecmp(s, names[i]) == 0)
            return i;
    return -1;
}

void log_close(void)
{
    if (g_file)
        fclose(g_file);
    g_file = NULL;
}

void log_msg(int level, const char *fmt, ...)
{
    if (level > g_level)
        return;
    char ts[32];
    struct timeval tv;
    struct tm tm;
    gettimeofday(&tv, NULL);
    localtime_r(&tv.tv_sec, &tm);
    size_t n = strftime(ts, sizeof ts, "%Y-%m-%d %H:%M:%S", &tm);
    snprintf(ts + n, sizeof ts - n, ".%03ld", (long)(tv.tv_usec / 1000));

    char msg[1024];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof msg, fmt, ap);
    va_end(ap);

    fprintf(stderr, "%s [%s] %s\n", ts, names[level], msg);
    if (g_file)
        fprintf(g_file, "%s [%s] %s\n", ts, names[level], msg);
}
