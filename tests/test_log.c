#include "log.h"
#include <string.h>

int main(int argc, char **argv) {
    if (argc != 2 || log_init(argv[1], "info") != 0) return 1;
    char text[4096];
    memset(text, 'x', sizeof(text) - 1);
    text[sizeof(text) - 1] = 0;
    for (int i = 0; i < 2200; i++) LOG_INFO("%d quote=\" slash=\\ %s", i, text);
    log_close();
    return 0;
}
