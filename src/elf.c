#include <string.h>

#include "malvc.h"

static uint16_t read_u16(const uint8_t *p, int little_endian)
{
    if (little_endian) {
        return (uint16_t)(p[0] | ((uint16_t)p[1] << 8));
    }
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static uint32_t read_u32(const uint8_t *p, int little_endian)
{
    if (little_endian) {
        return (uint32_t)p[0] |
               ((uint32_t)p[1] << 8) |
               ((uint32_t)p[2] << 16) |
               ((uint32_t)p[3] << 24);
    }
    return ((uint32_t)p[0] << 24) |
           ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) |
           (uint32_t)p[3];
}

static uint64_t read_u64(const uint8_t *p, int little_endian)
{
    uint64_t value = 0;
    int i;

    if (little_endian) {
        for (i = 7; i >= 0; i--) {
            value = (value << 8) | p[i];
        }
    } else {
        for (i = 0; i < 8; i++) {
            value = (value << 8) | p[i];
        }
    }
    return value;
}

static uint64_t read_addr(const uint8_t *p, int is_64, int little_endian)
{
    if (is_64) {
        return read_u64(p, little_endian);
    }
    return read_u32(p, little_endian);
}

const char *elf_type_name(uint16_t type)
{
    switch (type) {
    case 0:
        return "NONE";
    case 1:
        return "REL (relocavel)";
    case 2:
        return "EXEC (executavel)";
    case 3:
        return "DYN (dinamico/PIE)";
    case 4:
        return "CORE";
    default:
        return "desconhecido";
    }
}

const char *elf_machine_name(uint16_t machine)
{
    switch (machine) {
    case 0:
        return "nenhuma";
    case 3:
        return "x86";
    case 40:
        return "ARM";
    case 62:
        return "x86_64";
    case 183:
        return "AArch64";
    case 243:
        return "RISC-V";
    default:
        return "desconhecida";
    }
}

int elf_parse(const sample_t *sample, elf_info_t *info)
{
    const uint8_t *data;
    size_t expected_size;
    size_t table_base;
    uint16_t ehsize;

    if (sample == NULL || info == NULL || sample->data == NULL) {
        return -1;
    }

    memset(info, 0, sizeof(*info));
    data = sample->data;

    if (sample->size < 16 ||
        data[0] != 0x7f || data[1] != 'E' ||
        data[2] != 'L' || data[3] != 'F') {
        return -1;
    }

    if (data[4] == 1) {
        info->is_64 = 0;
    } else if (data[4] == 2) {
        info->is_64 = 1;
    } else {
        return -1;
    }

    if (data[5] == 1) {
        info->little_endian = 1;
    } else if (data[5] == 2) {
        info->little_endian = 0;
    } else {
        return -1;
    }

    expected_size = info->is_64 ? 64 : 52;
    if (sample->size < expected_size) {
        return -1;
    }

    table_base = info->is_64 ? 52 : 40;
    ehsize = read_u16(data + table_base, info->little_endian);
    if (ehsize < expected_size) {
        return -1;
    }

    info->type = read_u16(data + 16, info->little_endian);
    info->machine = read_u16(data + 18, info->little_endian);
    info->entry = read_addr(data + 24, info->is_64, info->little_endian);
    info->phoff = read_addr(data + (info->is_64 ? 32 : 28),
                            info->is_64, info->little_endian);
    info->shoff = read_addr(data + (info->is_64 ? 40 : 32),
                            info->is_64, info->little_endian);
    info->phentsize = read_u16(data + table_base + 2, info->little_endian);
    info->phnum = read_u16(data + table_base + 4, info->little_endian);
    info->shentsize = read_u16(data + table_base + 6, info->little_endian);
    info->shnum = read_u16(data + table_base + 8, info->little_endian);
    info->shstrndx = read_u16(data + table_base + 10, info->little_endian);

    return 0;
}
