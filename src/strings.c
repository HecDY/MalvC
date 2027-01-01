#include <ctype.h>
#include <stdio.h>
#include <string.h>

#include "malvc.h"

#define MIN_STRING_LEN 4
#define MAX_PRINT_LEN 80

static const char *const SUSPICIOUS_PATTERNS[] = {
    "/bin/sh",
    "/bin/bash",
    "LD_PRELOAD",
    "/proc/",
    "ptrace",
    "process_vm_writev",
    "memfd_create",
    "VirtualAllocEx",
    "WriteProcessMemory",
    "CreateRemoteThread",
    "NtCreateThreadEx",
    "QueueUserAPC",
    "SetWindowsHookEx",
    "powershell",
    "cmd.exe",
    "http://",
    "https://",
    "curl ",
    "wget "
};

static const size_t SUSPICIOUS_COUNT =
    sizeof(SUSPICIOUS_PATTERNS) / sizeof(SUSPICIOUS_PATTERNS[0]);

static int is_printable_byte(uint8_t byte)
{
    return byte >= 32 && byte <= 126;
}

static int contains_ci(const uint8_t *data, size_t len, const char *pattern)
{
    size_t pattern_len = strlen(pattern);
    size_t i;
    size_t j;

    if (pattern_len > len) {
        return 0;
    }

    for (i = 0; i + pattern_len <= len; i++) {
        int match = 1;

        for (j = 0; j < pattern_len; j++) {
            if (tolower(data[i + j]) != tolower((uint8_t)pattern[j])) {
                match = 0;
                break;
            }
        }

        if (match) {
            return 1;
        }
    }

    return 0;
}

static void check_string(const sample_t *sample, size_t start, size_t len,
                         strings_result_t *result)
{
    size_t i;

    result->total++;

    for (i = 0; i < SUSPICIOUS_COUNT; i++) {
        if (contains_ci(sample->data + start, len, SUSPICIOUS_PATTERNS[i])) {
            size_t print_len = len > MAX_PRINT_LEN ? MAX_PRINT_LEN : len;

            result->suspicious++;
            printf("[!] String suspeita @0x%zx: %.*s%s\n",
                   start, (int)print_len,
                   (const char *)(sample->data + start),
                   len > MAX_PRINT_LEN ? "..." : "");
            break;
        }
    }
}

void strings_scan(const sample_t *sample, strings_result_t *result)
{
    size_t i;
    size_t start = 0;
    int in_string = 0;

    if (sample == NULL || result == NULL) {
        return;
    }

    memset(result, 0, sizeof(*result));

    if (sample->data == NULL) {
        return;
    }

    for (i = 0; i <= sample->size; i++) {
        int printable = i < sample->size &&
                        is_printable_byte(sample->data[i]);

        if (printable && !in_string) {
            in_string = 1;
            start = i;
        } else if (!printable && in_string) {
            size_t len = i - start;

            if (len >= MIN_STRING_LEN) {
                check_string(sample, start, len, result);
            }
            in_string = 0;
        }
    }
}
