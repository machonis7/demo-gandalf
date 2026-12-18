/* Static test inputs only. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void check_command(void) {
    const char *value = getenv("TEST_VALUE");
    // ruleid: c-taint-command-injection
    system(value);
    // ok: c-taint-command-injection
    system("true");
}

void check_format(void) {
    const char *value = getenv("TEST_VALUE");
    // ruleid: c-taint-format-string
    printf(value);
    // ok: c-taint-format-string
    printf("%s", value);
}

void check_copy(void) {
    const char *value = getenv("TEST_VALUE");
    char buffer[32];
    // ruleid: c-taint-buffer-overflow
    strcpy(buffer, value);
    // ok: c-taint-buffer-overflow
    snprintf(buffer, sizeof buffer, "%s", value);
}

void check_file(void) {
    const char *name = getenv("TEST_NAME");
    // ruleid: c-taint-path-traversal
    fopen(name, "r");
    // ok: c-taint-path-traversal
    fopen("sample.txt", "r");
}
