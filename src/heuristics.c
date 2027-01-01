#include <stdio.h>

#include "malvc.h"

static void add_score(int *score, int points, const char *reason)
{
    *score += points;
    printf("    [score] +%d %s\n", points, reason);
}

static const char *verdict_name(int score)
{
    if (score >= 70) {
        return "provável packer";
    }
    if (score >= 40) {
        return "suspeito";
    }
    if (score >= 20) {
        return "sinal fraco";
    }
    return "limpo";
}

int heuristics_evaluate(const sample_t *sample, const elf_info_t *elf,
                        const elf_segments_result_t *segments,
                        const elf_sections_result_t *sections,
                        const pe_info_t *pe,
                        const pe_sections_result_t *pe_sections,
                        const pe_imports_result_t *pe_imports,
                        const pe_tls_result_t *pe_tls,
                        const pe_overlay_result_t *pe_overlay,
                        const strings_result_t *strings,
                        heuristics_result_t *result)
{
    int score = 0;
    char reason[128];

    if (sample == NULL || strings == NULL || result == NULL) {
        return -1;
    }

    printf("[*] Heurísticas\n");

    if (sample->entropy > 7.2) {
        snprintf(reason, sizeof(reason),
                 "entropia total alta (%.2f)", sample->entropy);
        add_score(&score, 25, reason);
    } else if (sample->entropy > 6.8) {
        snprintf(reason, sizeof(reason),
                 "entropia total elevada (%.2f)", sample->entropy);
        add_score(&score, 10, reason);
    }

    if (sample->type == FILE_TYPE_ELF) {
        if (elf == NULL) {
            add_score(&score, 20, "cabeçalho ELF inválido");
        } else {
            int executable = elf->type == 2 || elf->type == 3;

            if (executable && elf->phnum <= 3) {
                snprintf(reason, sizeof(reason),
                         "poucos program headers (%u)", elf->phnum);
                add_score(&score, 5, reason);
            }

            if (segments == NULL) {
                if (executable) {
                    add_score(&score, 15,
                              "tabela de program headers inválida ou ausente");
                }
            } else {
                int points = (int)segments->suspicious * 15;

                if (points > 30) {
                    points = 30;
                }
                if (points > 0) {
                    snprintf(reason, sizeof(reason),
                             "%zu segmento(s) suspeito(s)",
                             segments->suspicious);
                    add_score(&score, points, reason);
                }
                if (segments->has_rwx) {
                    add_score(&score, 10, "segmento RWX");
                }
                if (segments->entry_in_writable) {
                    add_score(&score, 20,
                              "entry point em segmento gravável");
                }
                if (executable && elf->entry != 0 &&
                    !segments->entry_in_executable) {
                    add_score(&score, 15,
                              "entry point fora de segmento executável");
                }
            }

            if (sections == NULL) {
                if (elf->shnum == 0) {
                    add_score(&score, 15, "sem tabela de seções");
                } else {
                    add_score(&score, 15, "tabela de seções inválida");
                }
            } else if (sections->suspicious > 0) {
                int points = (int)sections->suspicious * 10;

                if (points > 20) {
                    points = 20;
                }
                snprintf(reason, sizeof(reason),
                         "%zu seção(ões) suspeita(s)",
                         sections->suspicious);
                add_score(&score, points, reason);
            }
        }
    }

    if (sample->type == FILE_TYPE_PE) {
        if (pe == NULL) {
            add_score(&score, 20, "cabeçalho PE inválido");
        } else if (pe_sections == NULL) {
            add_score(&score, 15, "tabela de seções PE inválida");
        } else {
            if (pe_sections->known_packer_sections > 0) {
                snprintf(reason, sizeof(reason),
                       "%zu seção(ões) com nome de packer conhecido",
                       pe_sections->known_packer_sections);
                add_score(&score, 30, reason);
            }
            if (pe_sections->suspicious > 0) {
                int points = (int)pe_sections->suspicious * 10;

                if (points > 20) {
                    points = 20;
                }
                snprintf(reason, sizeof(reason),
                       "%zu seção(ões) PE suspeita(s)",
                       pe_sections->suspicious);
                add_score(&score, points, reason);
            }
            if (pe_sections->has_rwx) {
                add_score(&score, 10, "seção PE RWX");
            }
            if (pe_sections->entry_in_writable) {
                add_score(&score, 20,
                       "entry point em seção gravável");
            }
            if (pe->entry_rva != 0 &&
                !pe_sections->entry_in_executable) {
                add_score(&score, 15,
                       "entry point fora de seção executável");
            }
        }

        if (pe != NULL) {
            if (pe_imports == NULL) {
                add_score(&score, 15, "tabela de imports PE inválida");
            } else {
                if (!pe_imports->has_imports) {
                    add_score(&score, 10, "nenhum import PE");
                }
                if (pe_imports->suspicious > 0) {
                    int points = (int)pe_imports->suspicious * 5;

                    if (points > 15) {
                        points = 15;
                    }
                    snprintf(reason, sizeof(reason),
                           "%zu import(s) suspeito(s)",
                           pe_imports->suspicious);
                    add_score(&score, points, reason);
                }
                if (pe_imports->dynamic_resolution) {
                    add_score(&score, 10, "resolução dinâmica de API");
                }
                if (pe_imports->ordinal_imports > 0) {
                    snprintf(reason, sizeof(reason),
                           "%zu import(s) por ordinal",
                           pe_imports->ordinal_imports);
                    add_score(&score, 5, reason);
                }
            }

            if (pe_tls == NULL) {
                add_score(&score, 15, "diretório TLS PE inválido");
            } else {
                if (pe_tls->has_callbacks) {
                    snprintf(reason, sizeof(reason),
                             "%zu callback(s) TLS antes do entry point",
                             pe_tls->callbacks);
                    add_score(&score, 15, reason);
                }
                if (pe_tls->invalid_callbacks > 0) {
                    snprintf(reason, sizeof(reason),
                             "%zu callback(s) TLS fora da imagem",
                             pe_tls->invalid_callbacks);
                    add_score(&score, 10, reason);
                }
            }

            if (pe_overlay == NULL) {
                add_score(&score, 15,
                          "overlay PE inválido ou seção truncada");
            } else {
                if (pe_overlay->has_overlay) {
                    snprintf(reason, sizeof(reason),
                             "overlay de %zu bytes (%.1f%% do arquivo)",
                             pe_overlay->size, pe_overlay->ratio);
                    add_score(&score, 10, reason);

                    if (pe_overlay->ratio >= 50.0) {
                        add_score(&score, 15,
                                  "overlay maior que o próprio PE");
                    } else if (pe_overlay->ratio >= 25.0) {
                        add_score(&score, 10,
                                  "overlay grande em relação ao PE");
                    }
                    if (pe_overlay->entropy > 7.2) {
                        snprintf(reason, sizeof(reason),
                                 "entropia alta no overlay (%.2f)",
                                 pe_overlay->entropy);
                        add_score(&score, 10, reason);
                    }
                    if (pe_overlay->embedded_name != NULL) {
                        snprintf(reason, sizeof(reason),
                                 "magic %s embutida no overlay",
                                 pe_overlay->embedded_name);
                        add_score(&score, 15, reason);
                    }
                }
                if (pe_overlay->invalid_certificate) {
                    add_score(&score, 10,
                              "tabela de certificado PE inválida");
                }
                if (pe_overlay->trailing_size > 0) {
                    snprintf(reason, sizeof(reason),
                             "%zu byte(s) depois do certificado",
                             pe_overlay->trailing_size);
                    add_score(&score, 10, reason);
                }
            }
        }
    }

    if (strings->suspicious > 0) {
        int points = strings->suspicious >= 5
                         ? 10
                         : (int)strings->suspicious * 2;

        snprintf(reason, sizeof(reason),
                 "%zu string(s) suspeita(s)", strings->suspicious);
        add_score(&score, points, reason);
    }

    if (score == 0) {
        printf("    [score] nenhum sinal\n");
    }
    if (score > 100) {
        score = 100;
    }

    result->score = score;
    result->verdict = verdict_name(score);

    printf("[+] Score: %d/100, veredito: %s\n",
           result->score, result->verdict);

    return 0;
}
