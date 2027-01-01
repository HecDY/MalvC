#define _DEFAULT_SOURCE
#define _POSIX_C_SOURCE 200809L

#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include "malvc.h"

static file_type_t detect_type(const uint8_t *data, size_t size)
{
    if (size >= 4 &&
        data[0] == 0x7f && data[1] == 'E' &&
        data[2] == 'L' && data[3] == 'F') {
        return FILE_TYPE_ELF;
    }

    if (size >= 2 && data[0] == 'M' && data[1] == 'Z') {
        return FILE_TYPE_PE;
    }

    return FILE_TYPE_UNKNOWN;
}

const char *file_type_name(file_type_t type)
{
    switch (type) {
    case FILE_TYPE_ELF:
        return "ELF";
    case FILE_TYPE_PE:
        return "PE/DOS";
    case FILE_TYPE_UNKNOWN:
    default:
        return "desconhecido";
    }
}

int loader_load(const char *path, sample_t *sample)
{
    int fd;
    struct stat st;
    void *map;

    if (path == NULL || sample == NULL) {
        errno = EINVAL;
        return -1;
    }

    memset(sample, 0, sizeof(*sample));

    fd = open(path, O_RDONLY);
    if (fd < 0) {
        return -1;
    }

    if (fstat(fd, &st) < 0) {
        int saved = errno;
        close(fd);
        errno = saved;
        return -1;
    }

    if (!S_ISREG(st.st_mode) || st.st_size <= 0) {
        close(fd);
        errno = EINVAL;
        return -1;
    }

    map = mmap(NULL, (size_t)st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
    if (map == MAP_FAILED) {
        int saved = errno;
        close(fd);
        errno = saved;
        return -1;
    }

    close(fd);

    sample->path = path;
    sample->data = (const uint8_t *)map;
    sample->size = (size_t)st.st_size;
    sample->type = detect_type(sample->data, sample->size);

    return 0;
}

void loader_free(sample_t *sample)
{
    if (sample == NULL) {
        return;
    }

    if (sample->data != NULL && sample->size > 0) {
        munmap((void *)sample->data, sample->size);
    }

    memset(sample, 0, sizeof(*sample));
}
