/* A direct syscall to NtDelayExecution (Windows 10 x64 number 0x34), bypassing ntdll, for 5 s.
   The engine has no handler; Wainemu's must answer it and move the clock.
   Expected: "fx-sysdelay: st=00000000 moved=1". */
#include "common.h"

static unsigned long raw_delay(LARGE_INTEGER *iv)
{
    unsigned long st;
    __asm__ volatile(
        "subq $0x28, %%rsp\n\t"
        "xorl %%ecx, %%ecx\n\t"
        "movq %%rcx, %%r10\n\t"
        "movq %1, %%rdx\n\t"
        "movl $0x34, %%eax\n\t"
        "syscall\n\t"
        "addq $0x28, %%rsp\n\t"
        "movl %%eax, %0" : "=r"(st) : "r"(iv) : "rax", "rcx", "rdx", "r10", "r11", "memory");
    return st;
}

void start(void)
{
    LARGE_INTEGER iv;
    iv.QuadPart = -50000000LL;
    ULONGLONG t1 = GetTickCount64();
    unsigned long st = raw_delay(&iv);
    int moved = GetTickCount64() - t1 >= 5000;
    char msg[] = "fx-sysdelay: st=???????? moved=?";
    for (int i = 0; i < 8; i++) msg[16 + i] = "0123456789abcdef"[(st >> (28 - 4 * i)) & 0xF];
    msg[31] = '0' + moved;
    report("C:\\result_sysdelay.txt", msg);
    ExitProcess(0);
}
