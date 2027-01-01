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
    size_t directories_offset;
    size_t i;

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
          directories_offset = optional_offset + 112;
    } else if (magic == 0x10b) {
        if (optional_header_size < 96) {
            return -1;
        }
        info->is_64 = 0;
        info->image_base = read_u32(sample->data + optional_offset + 28);
        info->num_data_directories =
            read_u32(sample->data + optional_offset + 92);
          directories_offset = optional_offset + 96;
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

    for (i = 0; i < 16 && i < info->num_data_directories; i++) {
        size_t offset = directories_offset + i * 8;

        if (offset + 8 > optional_offset + optional_header_size ||
            offset + 8 > sample->size) {
            break;
        }
        info->data_directories[i].rva =
            read_u32(sample->data + offset);
        info->data_directories[i].size =
            read_u32(sample->data + offset + 4);
    }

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

static int rva_to_offset(const sample_t *sample, const pe_info_t *pe,
                         uint32_t rva, size_t *offset)
{
    size_t i;

    if (sample == NULL || pe == NULL || offset == NULL ||
        sample->data == NULL) {
        return -1;
    }

    if (rva < pe->size_of_headers) {
        if (rva >= sample->size) {
            return -1;
        }
        *offset = rva;
        return 0;
    }

    if (pe->num_sections == 0 || pe->num_sections > 96 ||
        pe->section_table_offset > sample->size ||
        pe->num_sections >
            (sample->size - pe->section_table_offset) / 40) {
        return -1;
    }

    for (i = 0; i < pe->num_sections; i++) {
        pe_section_t section;
        uint32_t span;
        uint32_t delta;

        parse_section(sample, pe, i, &section);
        span = section.virtual_size > section.raw_size
                   ? section.virtual_size
                   : section.raw_size;

        if (rva >= section.virtual_address &&
            rva - section.virtual_address < span) {
            delta = rva - section.virtual_address;
            if (delta >= section.raw_size ||
                section.raw_offset > sample->size ||
                delta > sample->size - section.raw_offset) {
                return -1;
            }
            *offset = section.raw_offset + delta;
            return 0;
        }
    }

    return -1;
}

static int read_c_string(const sample_t *sample, size_t offset,
                         const char **out, size_t *len)
{
    const uint8_t *start;
    const uint8_t *end;

    if (sample == NULL || out == NULL || len == NULL ||
        sample->data == NULL || offset >= sample->size) {
        return -1;
    }

    start = sample->data + offset;
    end = memchr(start, '\0', sample->size - offset);
    if (end == NULL) {
        return -1;
    }

    *len = (size_t)(end - start);
    if (*len == 0 || *len > 512) {
        return -1;
    }
    *out = (const char *)start;
    return 0;
}

static int is_suspicious_import(const char *name, size_t len)
{
    static const char *const names[] = {
        "LoadLibraryA", "LoadLibraryW", "LoadLibraryExA",
        "LoadLibraryExW", "GetProcAddress",
        "VirtualAlloc", "VirtualAllocEx", "VirtualProtect",
        "VirtualProtectEx", "WriteProcessMemory",
        "ReadProcessMemory", "OpenProcess",
        "CreateRemoteThread", "CreateRemoteThreadEx",
        "NtCreateThreadEx", "RtlCreateUserThread",
        "QueueUserAPC", "SetWindowsHookExA", "SetWindowsHookExW",
        "WinExec", "ShellExecuteA", "ShellExecuteW",
        "URLDownloadToFileA", "URLDownloadToFileW",
        "InternetOpenA", "InternetOpenW",
        "HttpSendRequestA", "HttpSendRequestW",
        "IsDebuggerPresent", "CheckRemoteDebuggerPresent",
        "NtQueryInformationProcess", "AdjustTokenPrivileges"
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

int pe_imports_scan(const sample_t *sample, const pe_info_t *pe,
                    pe_imports_result_t *result)
{
    uint32_t import_rva;
    size_t descriptor_offset;
    size_t descriptor_index;
    int saw_load_library = 0;
    int saw_get_proc_address = 0;

    if (sample == NULL || pe == NULL || result == NULL ||
        sample->data == NULL) {
        return -1;
    }

    memset(result, 0, sizeof(*result));

    if (pe->num_data_directories <= 1) {
        return 0;
    }

    import_rva = pe->data_directories[1].rva;
    if (import_rva == 0) {
        return 0;
    }
    if (rva_to_offset(sample, pe, import_rva, &descriptor_offset) != 0) {
        return -1;
    }

    printf("[*] Imports PE\n");

    for (descriptor_index = 0; descriptor_index < 256;
         descriptor_index++) {
        size_t offset = descriptor_offset + descriptor_index * 20;
        const uint8_t *descriptor;
        uint32_t original_first_thunk;
        uint32_t name_rva;
        uint32_t first_thunk;
        uint32_t thunk_rva;
        size_t name_offset;
        size_t thunk_offset;
        size_t function_index;
        const char *dll_name;
        size_t dll_len;

        if (offset > sample->size || 20 > sample->size - offset) {
            return -1;
        }

        descriptor = sample->data + offset;
        original_first_thunk = read_u32(descriptor);
        name_rva = read_u32(descriptor + 12);
        first_thunk = read_u32(descriptor + 16);

        if (original_first_thunk == 0 && name_rva == 0 &&
            first_thunk == 0) {
            break;
        }
        if (name_rva == 0 ||
            rva_to_offset(sample, pe, name_rva, &name_offset) != 0 ||
            read_c_string(sample, name_offset, &dll_name, &dll_len) != 0) {
            return -1;
        }

        thunk_rva = original_first_thunk != 0 ? original_first_thunk
                                              : first_thunk;
        if (thunk_rva == 0 ||
            rva_to_offset(sample, pe, thunk_rva, &thunk_offset) != 0) {
            return -1;
        }

        result->dlls++;
        result->has_imports = 1;

        for (function_index = 0; function_index < 4096;
             function_index++) {
            size_t entry_size = pe->is_64 ? 8 : 4;
            size_t entry_offset = thunk_offset +
                                  function_index * entry_size;
            uint64_t entry;
            int ordinal_import;

            if (entry_offset > sample->size ||
                entry_size > sample->size - entry_offset) {
                return -1;
            }

            entry = pe->is_64
                        ? read_u64(sample->data + entry_offset)
                        : read_u32(sample->data + entry_offset);
            if (entry == 0) {
                break;
            }

            result->total++;
            ordinal_import = pe->is_64
                                 ? (entry & 0x8000000000000000ULL) != 0
                                 : (entry & 0x80000000ULL) != 0;

            if (ordinal_import) {
                result->ordinal_imports++;
                printf("    %.*s!#%u\n", (int)dll_len, dll_name,
                       (unsigned int)(entry & 0xffff));
            } else {
                uint32_t hint_name_rva =
                    (uint32_t)(entry & 0x7fffffffULL);
                size_t hint_offset;
                const char *function_name;
                size_t function_len;
                int suspicious;

                if (rva_to_offset(sample, pe, hint_name_rva,
                                  &hint_offset) != 0 ||
                    hint_offset + 2 > sample->size ||
                    read_c_string(sample, hint_offset + 2,
                                  &function_name, &function_len) != 0) {
                    return -1;
                }

                suspicious = is_suspicious_import(function_name,
                                                  function_len);
                if (suspicious) {
                    result->suspicious++;
                }
                if (function_len >= 11 &&
                    memcmp(function_name, "LoadLibrary", 11) == 0) {
                    saw_load_library = 1;
                }
                if (function_len == 14 &&
                    memcmp(function_name, "GetProcAddress", 14) == 0) {
                    saw_get_proc_address = 1;
                }

                printf("    %.*s!%.*s%s\n", (int)dll_len, dll_name,
                       (int)function_len, function_name,
                       suspicious ? " [!]" : "");
            }
        }

        if (function_index == 4096) {
            return -1;
        }
    }

    if (descriptor_index == 256) {
        return -1;
    }

    result->dynamic_resolution =
        saw_load_library && saw_get_proc_address;
    return 0;
}

int pe_tls_scan(const sample_t *sample, const pe_info_t *pe,
                pe_tls_result_t *result)
{
    uint32_t tls_rva;
    uint32_t tls_size;
    size_t tls_offset;
    size_t struct_size;
    size_t callbacks_field_offset;
    uint64_t callbacks_va;
    uint64_t callbacks_rva;
    size_t callbacks_offset;
    size_t i;

    if (sample == NULL || pe == NULL || result == NULL ||
        sample->data == NULL) {
        return -1;
    }

    memset(result, 0, sizeof(*result));

    if (pe->num_data_directories <= 9) {
        return 0;
    }

    tls_rva = pe->data_directories[9].rva;
    tls_size = pe->data_directories[9].size;
    if (tls_rva == 0 && tls_size == 0) {
        return 0;
    }

    result->has_tls = 1;
    result->directory_rva = tls_rva;
    result->directory_size = tls_size;

    struct_size = pe->is_64 ? 40 : 24;
    if (tls_rva == 0 || tls_size < struct_size ||
        rva_to_offset(sample, pe, tls_rva, &tls_offset) != 0 ||
        tls_offset > sample->size ||
        struct_size > sample->size - tls_offset) {
        return -1;
    }

    callbacks_field_offset = pe->is_64 ? 24 : 12;
    callbacks_va = pe->is_64
                       ? read_u64(sample->data + tls_offset +
                                  callbacks_field_offset)
                       : read_u32(sample->data + tls_offset +
                                  callbacks_field_offset);
    result->callbacks_va = callbacks_va;

    printf("[*] TLS PE\n");
    printf("    diretório RVA 0x%x, tamanho %u\n", tls_rva, tls_size);

    if (callbacks_va == 0) {
        printf("    sem array de callbacks\n");
        return 0;
    }

    if (callbacks_va < pe->image_base) {
        return -1;
    }
    callbacks_rva = callbacks_va - pe->image_base;
    if (callbacks_rva > 0xffffffffULL ||
        rva_to_offset(sample, pe, (uint32_t)callbacks_rva,
                      &callbacks_offset) != 0) {
        return -1;
    }

    printf("    callbacks em VA 0x%llx, RVA 0x%llx\n",
           (unsigned long long)callbacks_va,
           (unsigned long long)callbacks_rva);

    for (i = 0; i < 64; i++) {
        size_t entry_size = pe->is_64 ? 8 : 4;
        size_t entry_offset = callbacks_offset + i * entry_size;
        uint64_t callback_va;

        if (entry_offset > sample->size ||
            entry_size > sample->size - entry_offset) {
            return -1;
        }

        callback_va = pe->is_64
                          ? read_u64(sample->data + entry_offset)
                          : read_u32(sample->data + entry_offset);
        if (callback_va == 0) {
            return 0;
        }

        result->callbacks++;
        result->has_callbacks = 1;

        if (callback_va < pe->image_base ||
            callback_va - pe->image_base > 0xffffffffULL ||
            (pe->size_of_image != 0 &&
             callback_va - pe->image_base >= pe->size_of_image)) {
            result->invalid_callbacks++;
            printf("    callback %zu: VA 0x%llx [!] fora da imagem\n",
                   i, (unsigned long long)callback_va);
        } else {
            printf("    callback %zu: RVA 0x%llx\n", i,
                   (unsigned long long)(callback_va - pe->image_base));
        }
    }

    return -1;
}

static const char *overlay_magic_name(const uint8_t *data, size_t size)
{
    if (size >= 2 && data[0] == 'M' && data[1] == 'Z') {
        return "PE/DOS (MZ)";
    }
    if (size >= 4 && data[0] == 0x7f && memcmp(data + 1, "ELF", 3) == 0) {
        return "ELF";
    }
    if (size >= 4 && data[0] == 'P' && data[1] == 'K' &&
        ((data[2] == 0x03 && data[3] == 0x04) ||
         (data[2] == 0x05 && data[3] == 0x06) ||
         (data[2] == 0x07 && data[3] == 0x08))) {
        return "ZIP";
    }
    if (size >= 4 && memcmp(data, "Rar!", 4) == 0) {
        return "RAR";
    }
    if (size >= 6 && data[0] == '7' && data[1] == 'z' &&
        data[2] == 0xbc && data[3] == 0xaf &&
        data[4] == 0x27 && data[5] == 0x1c) {
        return "7z";
    }
    if (size >= 2 && data[0] == 0x1f && data[1] == 0x8b) {
        return "gzip";
    }
    if (size >= 6 && data[0] == 0xfd && memcmp(data + 1, "7zXZ", 4) == 0 &&
        data[5] == 0x00) {
        return "xz";
    }
    return NULL;
}

int pe_overlay_scan(const sample_t *sample, const pe_info_t *pe,
                    pe_overlay_result_t *result)
{
    size_t i;
    size_t expected_end;
    size_t overlay_offset;
    size_t overlay_end;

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

    expected_end = pe->section_table_offset + pe->num_sections * 40;

    for (i = 0; i < pe->num_sections; i++) {
        pe_section_t section;
        size_t section_end;

        parse_section(sample, pe, i, &section);
        if (section.raw_size == 0) {
            continue;
        }
        if (section.raw_offset > sample->size ||
            section.raw_size > sample->size - section.raw_offset) {
            return -1;
        }

        section_end = section.raw_offset + section.raw_size;
        if (section_end > expected_end) {
            expected_end = section_end;
        }
    }

    overlay_offset = expected_end;
    overlay_end = sample->size;

    if (pe->num_data_directories > 4) {
        size_t cert_offset = pe->data_directories[4].rva;
        size_t cert_size = pe->data_directories[4].size;

        if (cert_offset != 0 || cert_size != 0) {
            result->has_certificate = 1;
            result->certificate_offset = cert_offset;
            result->certificate_size = cert_size;

            if (cert_offset < expected_end ||
                cert_offset > sample->size ||
                cert_size > sample->size - cert_offset) {
                result->invalid_certificate = 1;
            } else if (cert_offset > expected_end) {
                overlay_end = cert_offset;
                result->trailing_size =
                    sample->size - (cert_offset + cert_size);
            } else {
                overlay_offset = cert_offset + cert_size;
            }
        }
    }

    result->offset = overlay_offset;
    if (overlay_end > overlay_offset) {
        result->has_overlay = 1;
        result->size = overlay_end - overlay_offset;
        result->entropy = entropy_shannon(sample->data + overlay_offset,
                                          result->size);
        result->ratio = sample->size != 0
                            ? (double)result->size * 100.0 /
                                  (double)sample->size
                            : 0.0;
        result->embedded_name =
            overlay_magic_name(sample->data + overlay_offset,
                               result->size);
    }

    if (result->has_overlay || result->has_certificate) {
        printf("[*] Overlay PE\n");
        printf("    fim das seções em offset %zu\n", expected_end);
        if (result->has_certificate) {
            printf("    certificado em offset %zu, tamanho %zu%s\n",
                   result->certificate_offset,
                   result->certificate_size,
                   result->invalid_certificate ? " [!] inválido" : "");
        }
        if (result->has_overlay) {
            printf("    overlay em offset %zu, tamanho %zu bytes "
                   "(%.1f%% do arquivo), entropia %.2f\n",
                   result->offset, result->size, result->ratio,
                   result->entropy);
            if (result->embedded_name != NULL) {
                printf("    [!] magic embutida no overlay: %s\n",
                       result->embedded_name);
            }
        }
        if (result->trailing_size > 0) {
            printf("    [!] %zu byte(s) depois do certificado\n",
                   result->trailing_size);
        }
    }

    return 0;
}
