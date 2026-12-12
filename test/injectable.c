/*
 * injectable.c -- minimal shared library for testing callDlOpen.
 *
 * Build:
 *     see CMakeLists.txt (target: injectable)
 *
 * Usage:
 *     pass the full path to injectable.so to callDlOpen.
 *     if it loaded successfully, /proc/<pid>/maps will show a line
 *     containing "injectable.so".
 *
 * __attribute__((constructor)) runs automatically when dlopen loads the
 * library, before dlopen returns. No explicit init call needed.
 */
#include <stdlib.h>
#include <stdio.h>

__attribute__((constructor))
static void on_load(void) {
    printf("hooked with shared library :3 \n");
}
