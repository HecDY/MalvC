#include <stdio.h>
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

typedef struct {
    uint32_t name_offset;
    uint32_t type;
    uint64_t flags;
    uint64_t offset;
    uint64_t size;
} section_t;

static const char *section_type_name(uint32_t type)
{
    switch (type) {
    case 0:
        return "NULL";
    case 1:
        return "PROGBITS";
    case 2:
        return "SYMTAB";
    case 3:
        return "STRTAB";
    case 4:
        return "RELA";
    case 5:
        return "HASH";
    case 6:
        return "DYNAMIC";
    case 7:
        return "NOTE";
    case 8:
        return "NOBITS";
    case 9:
        return "REL";
    case 11:
        return "DYNSYM";
    case 14:
        return "INIT_ARRAY";
    case 15:
        return "FINI_ARRAY";
    case 16:
        return "PREINIT";
    case 0x6ffffff6:
        return "GNU_HASH";
    case 0x6ffffffd:
        return "VERDEF";
    case 0x6ffffffe:
        return "VERNEED";
    case 0x6fffffff:
        return "VERSYM";
    default:
        return "OUTRO";
    }
}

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

static void parse_section(const sample_t *sample, const elf_info_t *elf,
                          size_t index, section_t *out)
{
    const uint8_t *p = sample->data + elf->shoff +
                       index * elf->shentsize;
    int little = elf->little_endian;

    out->name_offset = read_u32(p, little);
    out->type = read_u32(p + 4, little);

    if (elf->is_64) {
        out->flags = read_u64(p + 8, little);
        out->offset = read_u64(p + 24, little);
        out->size = read_u64(p + 32, little);
    } else {
        out->flags = read_u32(p + 8, little);
        out->offset = read_u32(p + 16, little);
        out->size = read_u32(p + 20, little);
    }
}

int elf_sections_scan(const sample_t *sample, const elf_info_t *elf,
                      elf_sections_result_t *result)
{
    size_t expected_shentsize;
    uint64_t shstr_offset = 0;
    uint64_t shstr_size = 0;
    size_t i;

    if (sample == NULL || elf == NULL || result == NULL ||
        sample->data == NULL) {
        return -1;
    }

    memset(result, 0, sizeof(*result));

    expected_shentsize = elf->is_64 ? 64 : 40;

    if (elf->shnum == 0 || elf->shoff == 0 ||
        elf->shentsize < expected_shentsize) {
        return -1;
    }

    if (elf->shoff > sample->size ||
        elf->shnum > (sample->size - elf->shoff) / elf->shentsize) {
        return -1;
    }

    if (elf->shstrndx != 0) {
        section_t shstr;

        if (elf->shstrndx >= elf->shnum) {
            return -1;
        }

        parse_section(sample, elf, elf->shstrndx, &shstr);
        shstr_offset = shstr.offset;
        shstr_size = shstr.size;

        if (shstr_offset > sample->size ||
            shstr_size > sample->size - shstr_offset) {
            return -1;
        }
    }

    printf("[*] Seções ELF\n");
    printf("    %-20s %-10s %-4s %-10s %-8s %s\n",
           "nome", "tipo", "perm", "offset", "tamanho", "entropia");

    for (i = 0; i < elf->shnum; i++) {
        section_t section;
        const char *name = "<sem nome>";
        size_t name_len = strlen(name);
        char perm[4];
        char entropy_buf[16];
        double entropy = 0.0;
        int has_data = 0;
        int invalid_data = 0;
        int rwx;
        int high_entropy = 0;
        int known_packer;
        int suspicious;

        parse_section(sample, elf, i, &section);

        if (i == 0 && section.type == 0) {
            continue;
        }

        if (section.name_offset < shstr_size) {
            const char *candidate = (const char *)(sample->data +
                                    shstr_offset + section.name_offset);
            size_t max_len = (size_t)(shstr_size - section.name_offset);
            size_t len = 0;

            while (len < max_len && candidate[len] != '\0') {
                len++;
            }
            if (len > 0) {
                name = candidate;
                name_len = len;
            }
        }

        perm[0] = (section.flags & 0x2) ? 'r' : '-';
        perm[1] = (section.flags & 0x1) ? 'w' : '-';
        perm[2] = (section.flags & 0x4) ? 'x' : '-';
        perm[3] = '\0';

        if (section.type != 8 && section.size > 0) {
            if (section.offset > sample->size ||
                section.size > sample->size - section.offset) {
                invalid_data = 1;
            } else {
                has_data = 1;
                entropy = entropy_shannon(sample->data + section.offset,
                                          (size_t)section.size);
            }
        }

        if (has_data) {
            snprintf(entropy_buf, sizeof(entropy_buf), "%.2f", entropy);
        } else {
            snprintf(entropy_buf, sizeof(entropy_buf), "n/a");
        }

        rwx = (section.flags & 0x1) && (section.flags & 0x4);
        high_entropy = has_data && section.size >= 1024 && entropy > 7.2;
        known_packer = is_known_packer_name(name, name_len);
        suspicious = invalid_data || rwx || high_entropy || known_packer;

        result->total++;
        if (suspicious) {
            result->suspicious++;
        }

        printf("    %-20.*s %-10s %-4s 0x%-8llx %-8llu %s%s\n",
               (int)(name_len > 20 ? 20 : name_len), name,
               section_type_name(section.type), perm,
               (unsigned long long)section.offset,
               (unsigned long long)section.size,
               entropy_buf, suspicious ? " [!]" : "");

        if (suspicious) {
            printf("        [!]%s%s%s%s\n",
                   invalid_data ? " dados fora do arquivo" : "",
                   rwx ? " RWX" : "",
                   high_entropy ? " entropia alta" : "",
                   known_packer ? " nome de packer" : "");
        }
    }

    return 0;
}

typedef struct {
    uint32_t type;
    uint32_t flags;
    uint64_t offset;
    uint64_t vaddr;
    uint64_t filesz;
    uint64_t memsz;
} segment_t;

static const char *segment_type_name(uint32_t type)
{
    switch (type) {
    case 0:
        return "NULL";
    case 1:
        return "LOAD";
    case 2:
        return "DYNAMIC";
    case 3:
        return "INTERP";
    case 4:
        return "NOTE";
    case 6:
        return "PHDR";
    case 7:
        return "TLS";
    case 0x6474e550:
        return "GNU_EH_FRAME";
    case 0x6474e551:
        return "GNU_STACK";
    case 0x6474e552:
        return "GNU_RELRO";
    case 0x6474e553:
        return "GNU_PROPERTY";
    default:
        return "OUTRO";
    }
}

static void parse_segment(const sample_t *sample, const elf_info_t *elf,
                          size_t index, segment_t *out)
{
    const uint8_t *p = sample->data + elf->phoff +
                       index * elf->phentsize;
    int little = elf->little_endian;

    out->type = read_u32(p, little);

    if (elf->is_64) {
        out->flags = read_u32(p + 4, little);
        out->offset = read_u64(p + 8, little);
        out->vaddr = read_u64(p + 16, little);
        out->filesz = read_u64(p + 32, little);
        out->memsz = read_u64(p + 40, little);
    } else {
        out->offset = read_u32(p + 4, little);
        out->vaddr = read_u32(p + 8, little);
        out->filesz = read_u32(p + 16, little);
        out->memsz = read_u32(p + 20, little);
        out->flags = read_u32(p + 24, little);
    }
}

int elf_segments_scan(const sample_t *sample, const elf_info_t *elf,
                      elf_segments_result_t *result)
{
    size_t expected_phentsize;
    size_t i;

    if (sample == NULL || elf == NULL || result == NULL ||
        sample->data == NULL) {
        return -1;
    }

    memset(result, 0, sizeof(*result));

    expected_phentsize = elf->is_64 ? 56 : 32;

    if (elf->phnum == 0 || elf->phoff == 0 ||
        elf->phentsize < expected_phentsize) {
        return -1;
    }

    if (elf->phoff > sample->size ||
        elf->phnum > (sample->size - elf->phoff) / elf->phentsize) {
        return -1;
    }

    printf("[*] Segmentos ELF\n");
    printf("    %-12s %-4s %-10s %-10s %-8s %-8s %s\n",
           "tipo", "perm", "offset", "vaddr", "filesz", "memsz",
           "entropia");

    for (i = 0; i < elf->phnum; i++) {
        segment_t segment;
        char perm[4];
        char entropy_buf[16];
        double entropy = 0.0;
        int has_data = 0;
        int invalid_data = 0;
        int rwx;
        int high_entropy = 0;
        int unpack_space = 0;
        int suspicious;

        parse_segment(sample, elf, i, &segment);

        if (segment.type == 0) {
            continue;
        }

        perm[0] = (segment.flags & 0x4) ? 'r' : '-';
        perm[1] = (segment.flags & 0x2) ? 'w' : '-';
        perm[2] = (segment.flags & 0x1) ? 'x' : '-';
        perm[3] = '\0';

        if (segment.filesz > 0) {
            if (segment.offset > sample->size ||
                segment.filesz > sample->size - segment.offset) {
                invalid_data = 1;
            } else {
                has_data = 1;
                entropy = entropy_shannon(sample->data + segment.offset,
                                          (size_t)segment.filesz);
            }
        }

        if (has_data) {
            snprintf(entropy_buf, sizeof(entropy_buf), "%.2f", entropy);
        } else {
            snprintf(entropy_buf, sizeof(entropy_buf), "n/a");
        }

        rwx = (segment.flags & 0x4) && (segment.flags & 0x2) &&
              (segment.flags & 0x1);
        high_entropy = segment.type == 1 && has_data &&
                       segment.filesz >= 1024 && entropy > 7.2;
        unpack_space = segment.type == 1 &&
                       segment.memsz > segment.filesz &&
                       segment.memsz - segment.filesz >= 8192 &&
                       segment.filesz <= segment.memsz / 2;
        suspicious = invalid_data || rwx || high_entropy || unpack_space;

        if (segment.type == 1 && elf->entry >= segment.vaddr &&
            elf->entry - segment.vaddr < segment.memsz) {
            if (segment.flags & 0x1) {
                result->entry_in_executable = 1;
            }
            if (segment.flags & 0x2) {
                result->entry_in_writable = 1;
            }
        }

        result->total++;
        if (rwx) {
            result->has_rwx = 1;
        }
        if (suspicious) {
            result->suspicious++;
        }

        printf("    %-12s %-4s 0x%-8llx 0x%-8llx %-8llu %-8llu %s%s\n",
               segment_type_name(segment.type), perm,
               (unsigned long long)segment.offset,
               (unsigned long long)segment.vaddr,
               (unsigned long long)segment.filesz,
               (unsigned long long)segment.memsz,
               entropy_buf, suspicious ? " [!]" : "");

        if (suspicious) {
            printf("        [!]%s%s%s%s\n",
                   invalid_data ? " dados fora do arquivo" : "",
                   rwx ? " RWX" : "",
                   high_entropy ? " entropia alta" : "",
                   unpack_space ? " memsz muito maior que filesz" : "");
        }
    }

    return 0;
}
