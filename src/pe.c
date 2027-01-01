#include <string.h>

#include "malvc.h"

static uint16_t read_u16(const uint8_t *p)
{
    return (uint16_t)(p[0] | (p[1] << 8));
}

static uint32_t read_u32(const uint8_t *p)
{
    return (uint32_t)p[0] |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static uint64_t read_u64(const uint8_t *p)
{
    return (uint64_t)read_u32(p) |
           ((uint64_t)read_u32(p + 4) << 32);
}

int pe_parse(const sample_t *sample, pe_info_t *info)
{
    uint32_t e_lfanew;
    size_t coff_offset;
    size_t optional_offset;
    uint16_t optional_header_size;
    uint16_t magic;

    if (sample == NULL || info == NULL || sample->data == NULL ||
        sample->size < 64) {
        return -1;
    }

    if (sample->data[0] != 'M' || sample->data[1] != 'Z') {
        return -1;
    }

    e_lfanew = read_u32(sample->data + 0x3c);

    if (e_lfanew < 64 || e_lfanew > sample->size ||
        sample->size - e_lfanew < 24) {
        return -1;
    }

    if (memcmp(sample->data + e_lfanew, "PE\0\0", 4) != 0) {
        return -1;
    }

    coff_offset = e_lfanew + 4;
    optional_offset = coff_offset + 20;
    optional_header_size = read_u16(sample->data + coff_offset + 16);

    if (optional_offset > sample->size ||
        optional_header_size > sample->size - optional_offset ||
        optional_header_size < 72) {
        return -1;
    }

    magic = read_u16(sample->data + optional_offset);

    memset(info, 0, sizeof(*info));

    if (magic == 0x20b) {
        if (optional_header_size < 112) {
            return -1;
        }
        info->is_64 = 1;
        info->image_base = read_u64(sample->data + optional_offset + 24);
        info->num_data_directories =
            read_u32(sample->data + optional_offset + 108);
    } else if (magic == 0x10b) {
        if (optional_header_size < 96) {
            return -1;
        }
        info->is_64 = 0;
        info->image_base = read_u32(sample->data + optional_offset + 28);
        info->num_data_directories =
            read_u32(sample->data + optional_offset + 92);
    } else {
        return -1;
    }

    info->machine = read_u16(sample->data + coff_offset);
    info->num_sections = read_u16(sample->data + coff_offset + 2);
    info->timestamp = read_u32(sample->data + coff_offset + 4);
    info->characteristics = read_u16(sample->data + coff_offset + 18);
    info->entry_rva = read_u32(sample->data + optional_offset + 16);
    info->size_of_image = read_u32(sample->data + optional_offset + 56);
    info->size_of_headers = read_u32(sample->data + optional_offset + 60);
    info->subsystem = read_u16(sample->data + optional_offset + 68);
    info->dll_characteristics =
        read_u16(sample->data + optional_offset + 70);
    info->section_table_offset = optional_offset + optional_header_size;

    return 0;
}

const char *pe_machine_name(uint16_t machine)
{
    switch (machine) {
    case 0x8664:
        return "x86_64";
    case 0x14c:
        return "i386";
    case 0xaa64:
        return "ARM64";
    case 0x1c0:
        return "ARM";
    case 0x200:
        return "IA64";
    default:
        return "desconhecida";
    }
}

const char *pe_subsystem_name(uint16_t subsystem)
{
    switch (subsystem) {
    case 1:
        return "nativo";
    case 2:
        return "Windows GUI";
    case 3:
        return "Windows console";
    case 9:
        return "Windows CE GUI";
    case 10:
        return "EFI application";
    default:
        return "desconhecido";
    }
}
