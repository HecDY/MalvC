#ifndef MALVC_H
#define MALVC_H

#include <stddef.h>
#include <stdint.h>

#define MALVC_VERSION "0.1.0"

typedef enum {
    FILE_TYPE_UNKNOWN = 0,
    FILE_TYPE_ELF,
    FILE_TYPE_PE
} file_type_t;

typedef struct {
    const char *path;
    const uint8_t *data;
    size_t size;
    file_type_t type;
    double entropy;
    int score;
} sample_t;

int loader_load(const char *path, sample_t *sample);
void loader_free(sample_t *sample);
const char *file_type_name(file_type_t type);

double entropy_shannon(const uint8_t *data, size_t size);

typedef struct {
    size_t total;
    size_t suspicious;
} strings_result_t;

void strings_scan(const sample_t *sample, strings_result_t *result);

#endif
