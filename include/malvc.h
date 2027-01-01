#ifndef MALVC_H
#define MALVC_H

#include <stddef.h>
#include <stdint.h>

#define MALVC_VERSION "0.4.0-dev"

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

typedef struct {
    int is_64;
    int little_endian;
    uint16_t type;
    uint16_t machine;
    uint64_t entry;
    uint64_t phoff;
    uint64_t shoff;
    uint16_t phentsize;
    uint16_t phnum;
    uint16_t shentsize;
    uint16_t shnum;
    uint16_t shstrndx;
} elf_info_t;

int elf_parse(const sample_t *sample, elf_info_t *info);
const char *elf_type_name(uint16_t type);
const char *elf_machine_name(uint16_t machine);

typedef struct {
    size_t total;
    size_t suspicious;
} elf_sections_result_t;

int elf_sections_scan(const sample_t *sample, const elf_info_t *elf,
                      elf_sections_result_t *result);

typedef struct {
    size_t total;
    size_t suspicious;
    int has_rwx;
    int entry_in_writable;
    int entry_in_executable;
} elf_segments_result_t;

int elf_segments_scan(const sample_t *sample, const elf_info_t *elf,
                      elf_segments_result_t *result);

typedef struct {
    int score;
    const char *verdict;
} heuristics_result_t;

typedef struct {
    uint32_t rva;
    uint32_t size;
} pe_data_directory_t;

typedef struct {
    int is_64;
    uint16_t machine;
    uint16_t num_sections;
    uint32_t timestamp;
    uint16_t characteristics;
    uint32_t entry_rva;
    uint64_t image_base;
    uint16_t subsystem;
    uint16_t dll_characteristics;
    uint32_t size_of_image;
    uint32_t size_of_headers;
    uint32_t num_data_directories;
    pe_data_directory_t data_directories[16];
    size_t section_table_offset;
} pe_info_t;

int pe_parse(const sample_t *sample, pe_info_t *info);
const char *pe_machine_name(uint16_t machine);
const char *pe_subsystem_name(uint16_t subsystem);

typedef struct {
    size_t total;
    size_t suspicious;
    size_t known_packer_sections;
    int has_rwx;
    int entry_in_writable;
    int entry_in_executable;
} pe_sections_result_t;

int pe_sections_scan(const sample_t *sample, const pe_info_t *pe,
                     pe_sections_result_t *result);

typedef struct {
    size_t dlls;
    size_t total;
    size_t suspicious;
    size_t ordinal_imports;
    int has_imports;
    int dynamic_resolution;
} pe_imports_result_t;

int pe_imports_scan(const sample_t *sample, const pe_info_t *pe,
                    pe_imports_result_t *result);

typedef struct {
    size_t callbacks;
    size_t invalid_callbacks;
    int has_tls;
    int has_callbacks;
    uint32_t directory_rva;
    uint32_t directory_size;
    uint64_t callbacks_va;
} pe_tls_result_t;

int pe_tls_scan(const sample_t *sample, const pe_info_t *pe,
                pe_tls_result_t *result);

typedef struct {
    size_t offset;
    size_t size;
    size_t trailing_size;
    size_t certificate_offset;
    size_t certificate_size;
    double entropy;
    double ratio;
    int has_overlay;
    int has_certificate;
    int invalid_certificate;
    const char *embedded_name;
} pe_overlay_result_t;

int pe_overlay_scan(const sample_t *sample, const pe_info_t *pe,
                    pe_overlay_result_t *result);

int heuristics_evaluate(const sample_t *sample, const elf_info_t *elf,
                        const elf_segments_result_t *segments,
                        const elf_sections_result_t *sections,
                        const pe_info_t *pe,
                        const pe_sections_result_t *pe_sections,
                        const pe_imports_result_t *pe_imports,
                        const pe_tls_result_t *pe_tls,
                        const pe_overlay_result_t *pe_overlay,
                        const strings_result_t *strings,
                        heuristics_result_t *result);

#endif
