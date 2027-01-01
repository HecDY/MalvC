#include <math.h>

#include "malvc.h"

/*
 * Entropia de Shannon, de 0.0 a 8.0 bits por byte.
 * 0.0 = tudo igual, 8.0 = totalmente aleatorio.
 */
double entropy_shannon(const uint8_t *data, size_t size)
{
    size_t counts[256] = {0};
    double entropy = 0.0;
    size_t i;

    if (data == NULL || size == 0) {
        return 0.0;
    }

    for (i = 0; i < size; i++) {
        counts[data[i]]++;
    }

    for (i = 0; i < 256; i++) {
        if (counts[i] > 0) {
            double p = (double)counts[i] / (double)size;
            entropy -= p * log2(p);
        }
    }

    return entropy;
}
