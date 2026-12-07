/* Strings decrypted in place at run time, as the test case's payload does, after code written at
   run time has run. The image dump at the end of the run must hold the plain text
   "wainemu-decoded-secret". */
#include "common.h"

static char secret[] = {'w'^0x33,'a'^0x33,'i'^0x33,'n'^0x33,'e'^0x33,'m'^0x33,'u'^0x33,'-'^0x33,'d'^0x33,'e'^0x33,
                        'c'^0x33,'o'^0x33,'d'^0x33,'e'^0x33,'d'^0x33,'-'^0x33,'s'^0x33,'e'^0x33,'c'^0x33,'r'^0x33,
                        'e'^0x33,'t'^0x33,0};

void start(void)
{
    unsigned char *p = VirtualAlloc(NULL, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    p[0] = 0xC3;                                  /* ret: code written at run time */
    ((void (*)(void))p)();
    for (int i = 0; secret[i]; i++) secret[i] ^= 0x33;
    report("C:\\result_strdec.txt", "fx-strdec: done");
    ExitProcess(0);
}
