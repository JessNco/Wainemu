/* Loops forever without calling any API: only a budget can stop it. */
#include "common.h"

void start(void)
{
    volatile unsigned long long n = 0;
    for (;;)
        n++;
}
