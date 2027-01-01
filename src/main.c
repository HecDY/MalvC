#include <inttypes.h>
#include <stdio.h>
#include <string.h>

#include "malvc.h"

static void usage(FILE *out, const char *prog)
{
    fprintf(out, "Uso: %s <arquivo>\n", prog);
    fprintf(out, "     %s --help\n", prog);
}

int main(int argc, char **argv)
{
    sample_t sample;
    strings_result_t strings;
    elf_info_t elf;
    elf_sections_result_t sections;
    elf_segments_result_t segments;

    printf("[*] MalvC v%s\n", MALVC_VERSION);

    if (argc == 2 &&
        (strcmp(argv[1], "--help") == 0 || strcmp(argv[1], "-h") == 0)) {
        usage(stdout, argv[0]);
        return 0;
    }

    if (argc != 2) {
        usage(stderr, argv[0]);
        return 1;
    }

    if (loader_load(argv[1], &sample) != 0) {
        fprintf(stderr, "[X] Erro ao carregar o alvo\n");
        perror(argv[1]);
        return 1;
    }

    printf("[+] Alvo: %s\n", sample.path);
    printf("[+] Tamanho: %zu bytes\n", sample.size);
    printf("[+] Tipo: %s\n", file_type_name(sample.type));
    sample.entropy = entropy_shannon(sample.data, sample.size);
    printf("[+] Entropia: %.2f\n", sample.entropy);
    if (sample.entropy > 7.2) {
        printf("[!] Entropia alta: possível packer ou dado comprimido\n");
    }

    int elf_ok = 0;
    int segments_ok = 0;
    int sections_ok = 0;
    pe_info_t pe;
    int pe_ok = 0;
    pe_sections_result_t pe_sections;
    int pe_sections_ok = 0;
    pe_imports_result_t pe_imports;
    int pe_imports_ok = 0;
    pe_tls_result_t pe_tls;
    int pe_tls_ok = 0;
    pe_overlay_result_t pe_overlay;
    int pe_overlay_ok = 0;
    heuristics_result_t heuristics;

    if (sample.type == FILE_TYPE_ELF) {
        printf("[*] Lendo cabeçalho ELF\n");
        if (elf_parse(&sample, &elf) != 0) {
            printf("[X] Cabeçalho ELF inválido ou truncado\n");
        } else {
            elf_ok = 1;
            printf("[+] Classe: ELF%d, %s\n", elf.is_64 ? 64 : 32,
                   elf.little_endian ? "little endian" : "big endian");
            printf("[+] Tipo ELF: %s\n", elf_type_name(elf.type));
            printf("[+] Máquina: %s\n", elf_machine_name(elf.machine));
            printf("[+] Entry point: 0x%" PRIx64 "\n", elf.entry);
            printf("[+] Program headers: %u em offset %" PRIu64 "\n",
                   elf.phnum, elf.phoff);
            printf("[+] Section headers: %u em offset %" PRIu64 "\n",
                   elf.shnum, elf.shoff);

            if (elf_segments_scan(&sample, &elf, &segments) != 0) {
                printf("[!] Tabela de program headers inválida ou ausente\n");
            } else {
                segments_ok = 1;
                printf("[+] Segmentos analisados: %zu, suspeitos: %zu\n",
                       segments.total, segments.suspicious);
                if (segments.entry_in_writable) {
                    printf("[!] Entry point em segmento gravável\n");
                }
                if (!segments.entry_in_executable) {
                    printf("[!] Entry point fora de segmento executável\n");
                }
            }

            if (elf_sections_scan(&sample, &elf, &sections) != 0) {
                printf("[!] Tabela de seções inválida ou ausente\n");
            } else {
                sections_ok = 1;
                printf("[+] Seções analisadas: %zu, suspeitas: %zu\n",
                       sections.total, sections.suspicious);
            }
        }
    }

    if (sample.type == FILE_TYPE_PE) {
        printf("[*] Lendo cabeçalho PE\n");
        if (pe_parse(&sample, &pe) != 0) {
            printf("[X] Cabeçalho PE inválido ou truncado\n");
        } else {
            pe_ok = 1;
            printf("[+] Classe: %s\n", pe.is_64 ? "PE32+" : "PE32");
            printf("[+] Máquina: %s\n", pe_machine_name(pe.machine));
            printf("[+] Seções: %u\n", pe.num_sections);
            printf("[+] Timestamp: 0x%08x\n", pe.timestamp);
            printf("[+] Entry point RVA: 0x%x\n", pe.entry_rva);
            printf("[+] Image base: 0x%" PRIx64 "\n", pe.image_base);
            printf("[+] Subsistema: %s (%u)\n",
                   pe_subsystem_name(pe.subsystem), pe.subsystem);
            printf("[+] Tamanho da imagem: %u bytes\n", pe.size_of_image);
            printf("[+] Diretórios de dados: %u\n",
                   pe.num_data_directories);
            printf("[+] Tabela de seções em offset %zu\n",
                   pe.section_table_offset);

            if (pe_sections_scan(&sample, &pe, &pe_sections) != 0) {
                printf("[!] Tabela de seções PE inválida ou ausente\n");
            } else {
                pe_sections_ok = 1;
                printf("[+] Seções analisadas: %zu, suspeitas: %zu\n",
                       pe_sections.total, pe_sections.suspicious);
                if (pe_sections.known_packer_sections > 0) {
                    printf("[!] Seções com nome de packer conhecido: %zu\n",
                           pe_sections.known_packer_sections);
                }
                if (pe_sections.entry_in_writable) {
                    printf("[!] Entry point em seção gravável\n");
                }
                if (pe.entry_rva != 0 &&
                    !pe_sections.entry_in_executable) {
                    printf("[!] Entry point fora de seção executável\n");
                }
            }

            if (pe_imports_scan(&sample, &pe, &pe_imports) != 0) {
                printf("[!] Tabela de imports PE inválida\n");
            } else {
                pe_imports_ok = 1;
                if (!pe_imports.has_imports) {
                    printf("[!] Nenhum import PE\n");
                } else {
                    printf("[+] Imports analisados: %zu DLL(s), "
                           "%zu função(ões), %zu suspeita(s)\n",
                           pe_imports.dlls, pe_imports.total,
                           pe_imports.suspicious);
                }
                if (pe_imports.dynamic_resolution) {
                    printf("[!] Resolução dinâmica de API "
                           "(LoadLibrary + GetProcAddress)\n");
                }
            }

            if (pe_tls_scan(&sample, &pe, &pe_tls) != 0) {
                printf("[!] Diretório TLS PE inválido\n");
            } else {
                pe_tls_ok = 1;
                if (!pe_tls.has_tls) {
                    printf("[+] Sem diretório TLS\n");
                } else if (!pe_tls.has_callbacks) {
                    printf("[+] TLS presente, sem callbacks\n");
                } else {
                    printf("[!] TLS com %zu callback(s), "
                           "%zu inválido(s)\n",
                           pe_tls.callbacks,
                           pe_tls.invalid_callbacks);
                }
            }

            if (pe_overlay_scan(&sample, &pe, &pe_overlay) != 0) {
                printf("[!] Overlay PE inválido ou seção truncada\n");
            } else {
                pe_overlay_ok = 1;
                if (!pe_overlay.has_overlay &&
                    !pe_overlay.has_certificate) {
                    printf("[+] Sem overlay\n");
                } else if (!pe_overlay.has_overlay) {
                    printf("[+] Sem overlay, certificado presente\n");
                } else {
                    printf("[!] Overlay de %zu bytes (%.1f%% do "
                           "arquivo), entropia %.2f\n",
                           pe_overlay.size, pe_overlay.ratio,
                           pe_overlay.entropy);
                }
            }
        }
    }

    printf("[*] Procurando strings suspeitas\n");
    strings_scan(&sample, &strings);
    printf("[+] Strings: %zu total, %zu suspeitas\n", strings.total, strings.suspicious);

    heuristics_evaluate(&sample,
                        elf_ok ? &elf : NULL,
                        segments_ok ? &segments : NULL,
                        sections_ok ? &sections : NULL,
                        pe_ok ? &pe : NULL,
                        pe_sections_ok ? &pe_sections : NULL,
                        pe_imports_ok ? &pe_imports : NULL,
                        pe_tls_ok ? &pe_tls : NULL,
                        pe_overlay_ok ? &pe_overlay : NULL,
                        &strings, &heuristics);

    loader_free(&sample);
    return 0;
}
