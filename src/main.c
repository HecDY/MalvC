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

    printf("[*] Procurando strings suspeitas\n");
    strings_scan(&sample, &strings);
    printf("[+] Strings: %zu total, %zu suspeitas\n", strings.total, strings.suspicious);

    heuristics_evaluate(&sample,
                        elf_ok ? &elf : NULL,
                        segments_ok ? &segments : NULL,
                        sections_ok ? &sections : NULL,
                        &strings, &heuristics);

    loader_free(&sample);
    return 0;
}
