/* Fixture (e): the environment probes protectors make inline, without any API call.
   rdtsc twice (delta), cpuid leaf 1 hypervisor bit (ECX bit 31), cpuid leaf 0x40000000 vendor,
   PEB->BeingDebugged and PEB->NtGlobalFlag read through gs:[0x60].
   Expected on a real, undebugged machine: "fx-probe: hv=0 bd=0 ngf=0 dt=<small> vendor=0".
   Under an emulator with deterministic time the whole line must be identical run to run. */
#include "common.h"
#include <intrin.h>

static void hex(char *o, unsigned long long v, int n)
{
    for (int i = 0; i < n; i++) o[i] = "0123456789ABCDEF"[(v >> (4 * (n - 1 - i))) & 0xF];
}

void start(void)
{
    int r[4];
    unsigned long long t1 = __rdtsc();
    __cpuid(r, 1);
    int hv = (r[2] >> 31) & 1;
    __cpuid(r, 0x40000000);
    int vendor = r[1] != 0;
    unsigned long long t2 = __rdtsc();
    unsigned char *peb = (unsigned char *)__readgsqword(0x60);
    int bd = peb[2];
    unsigned long ngf = *(unsigned long *)(peb + 0xBC);
    char msg[] = "fx-probe: hv=? bd=? ngf=???????? dt=???????? vendor=?";
    msg[13] = '0' + hv;
    msg[18] = '0' + (bd & 1);
    hex(msg + 24, ngf, 8);
    hex(msg + 36, t2 - t1, 8);
    msg[52] = '0' + vendor;
    report("C:\\result_probe.txt", msg);
    ExitProcess(0);
}
