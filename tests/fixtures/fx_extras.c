/* Fixture (d): threads and a direct system call.
   1. CreateThread runs a worker that sets a flag; the main thread waits for it.
   2. A direct `syscall` instruction for NtClose(0x1234) with the Windows 10/11 x64 number 0x0F,
      bypassing ntdll, the way VMProtect's and many loaders' syscall stubs do. On real Windows it
      returns STATUS_INVALID_HANDLE (0xC0000008).
   Expected: result_extras.txt "fx-extras: thread=1 sys=C0000008" (the second field shows what the
   emulator returned for the raw syscall, or ???????? if it never came back). */
#include "common.h"

static volatile LONG flag;

static DWORD WINAPI worker(LPVOID arg)
{
    InterlockedExchange(&flag, (LONG)(LONG_PTR)arg);
    return 7;
}

static unsigned long raw_ntclose(void)
{
    unsigned long st;
    __asm__ volatile(
        "movq $0x1234, %%rcx\n\t"
        "movq %%rcx, %%r10\n\t"
        "movl $0x0F, %%eax\n\t"
        "syscall\n\t"
        "movl %%eax, %0" : "=r"(st) :: "rax", "rcx", "r10", "r11", "memory");
    return st;
}

void start(void)
{
    HANDLE t = CreateThread(NULL, 0, worker, (LPVOID)1, 0, NULL);
    WaitForSingleObject(t, 5000);
    CloseHandle(t);
    char msg[] = "fx-extras: thread=? sys=????????";
    msg[18] = (char)('0' + flag);
    report("C:\\result_extras.txt", "fx-extras: thread done");
    unsigned long st = raw_ntclose();
    const char *hx = "0123456789ABCDEF";
    for (int i = 0; i < 8; i++) msg[24 + i] = hx[(st >> (28 - 4 * i)) & 0xF];
    report("C:\\result_extras.txt", msg);
    ExitProcess(0);
}
