#pragma once

int log_init(const char *directory, const char *level);
void log_close(void);
void log_message(const char *level, const char *format, ...)
    __attribute__((format(printf, 2, 3)));

#define LOG_INFO(...) log_message("info", __VA_ARGS__)
#define LOG_ERROR(...) log_message("error", __VA_ARGS__)
#define LOG_DEBUG(...) log_message("debug", __VA_ARGS__)
