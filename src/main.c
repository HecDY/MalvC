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
    printf("[!] Entropia ainda não implementada\n");

    loader_free(&sample);
    return 0;
}
