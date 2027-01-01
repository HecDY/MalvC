#include <stdio.h>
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

typedef struct {
    char name[9];
    size_t name_len;
    uint32_t virtual_size;
    uint32_t virtual_address;
    uint32_t raw_size;
    uint32_t raw_offset;
    uint32_t characteristics;
} pe_section_t;

static int is_known_packer_name(const char *name, size_t len)
{
    static const char *const names[] = {
        "UPX0", "UPX1", "UPX2", ".UPX",
        "MPRESS1", "MPRESS2",
        ".vmp0", ".vmp1", ".themida",
        ".aspack", ".adata", ".petite",
        ".nsp0", ".nsp1", ".nsp2"
    };
    size_t i;

    for (i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
        if (strlen(names[i]) == len &&
            memcmp(name, names[i], len) == 0) {
            return 1;
        }
    }
    return 0;
}

static void parse_section(const sample_t *sample, const pe_info_t *pe,
                          size_t index, pe_section_t *out)
{
    const uint8_t *p = sample->data + pe->section_table_offset +
                       index * 40;

    memcpy(out->name, p, 8);
    out->name[8] = '\0';
    out->name_len = strlen(out->name);
    out->virtual_size = read_u32(p + 8);
    out->virtual_address = read_u32(p + 12);
    out->raw_size = read_u32(p + 16);
    out->raw_offset = read_u32(p + 20);
    out->characteristics = read_u32(p + 36);
}

int pe_sections_scan(const sample_t *sample, const pe_info_t *pe,
                     pe_sections_result_t *result)
{
    size_t i;

    if (sample == NULL || pe == NULL || result == NULL ||
        sample->data == NULL) {
        return -1;
    }

    memset(result, 0, sizeof(*result));

    if (pe->num_sections == 0 || pe->num_sections > 96 ||
        pe->section_table_offset > sample->size ||
        pe->num_sections >
            (sample->size - pe->section_table_offset) / 40) {
        return -1;
    }

    printf("[*] Seções PE\n");
    printf("    %-12s %-4s %-10s %-8s %-10s %-8s %s\n",
           "nome", "perm", "RVA", "vsize", "raw_off", "raw_size",
           "entropia");

    for (i = 0; i < pe->num_sections; i++) {
        pe_section_t section;
        const char *name;
        size_t name_len;
        char perm[4];
        char entropy_buf[16];
        double entropy = 0.0;
        int has_data = 0;
        int invalid_data = 0;
        int rwx;
        int high_entropy = 0;
        int unpack_space;
        int known_packer;
        int suspicious;
        uint32_t span;

        parse_section(sample, pe, i, &section);

        if (section.name_len > 0) {
            name = section.name;
            name_len = section.name_len;
        } else {
            name = "<sem nome>";
            name_len = strlen(name);
        }

        perm[0] = (section.characteristics & 0x40000000) ? 'r' : '-';
        perm[1] = (section.characteristics & 0x80000000) ? 'w' : '-';
        perm[2] = (section.characteristics & 0x20000000) ? 'x' : '-';
        perm[3] = '\0';

        if (section.raw_size > 0) {
            if (section.raw_offset == 0 ||
                section.raw_offset > sample->size ||
                section.raw_size > sample->size - section.raw_offset) {
                invalid_data = 1;
            } else {
                has_data = 1;
                entropy = entropy_shannon(
                    sample->data + section.raw_offset, section.raw_size);
            }
        }

        if (has_data) {
            snprintf(entropy_buf, sizeof(entropy_buf), "%.2f", entropy);
        } else {
            snprintf(entropy_buf, sizeof(entropy_buf), "n/a");
        }

        rwx = (section.characteristics & 0x40000000) &&
              (section.characteristics & 0x80000000) &&
              (section.characteristics & 0x20000000);
        high_entropy = has_data && section.raw_size >= 1024 &&
                       entropy > 7.2;
        unpack_space = section.virtual_size >= 8192 &&
                       section.raw_size <= section.virtual_size / 2;
        known_packer = is_known_packer_name(name, name_len);
        suspicious = invalid_data || rwx || high_entropy ||
                     unpack_space || known_packer;

        span = section.virtual_size > section.raw_size
                   ? section.virtual_size
                   : section.raw_size;
        if (pe->entry_rva >= section.virtual_address &&
            pe->entry_rva - section.virtual_address < span) {
            if (section.characteristics & 0x20000000) {
                result->entry_in_executable = 1;
            }
            if (section.characteristics & 0x80000000) {
                result->entry_in_writable = 1;
            }
        }

        result->total++;
        if (known_packer) {
            result->known_packer_sections++;
        }
        if (rwx) {
            result->has_rwx = 1;
        }
        if (suspicious) {
            result->suspicious++;
        }

        printf("    %-12.*s %-4s 0x%-8x %-8u 0x%-8x %-8u %s%s\n",
               (int)(name_len > 12 ? 12 : name_len), name, perm,
               section.virtual_address, section.virtual_size,
               section.raw_offset, section.raw_size,
               entropy_buf, suspicious ? " [!]" : "");

        if (suspicious) {
            printf("        [!]%s%s%s%s%s\n",
                   invalid_data ? " dados fora do arquivo" : "",
                   rwx ? " RWX" : "",
                   high_entropy ? " entropia alta" : "",
                   unpack_space ? " vsize muito maior que raw_size" : "",
                   known_packer ? " nome de packer" : "");
        }
    }

    return 0;
}
