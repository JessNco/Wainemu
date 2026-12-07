/* For the second-pass override: calls an API that no Windows has (so the engine has no handler),
   checks whether cmd.exe exists, and reads the year from the system clock.
   Default profile: "fx-stub: r=00000001 cmd=1 year=2026". */
#include "common.h"

static void hex8(char *o, unsigned v)
{
    for (int i = 0; i < 8; i++) o[i] = "0123456789abcdef"[(v >> (28 - 4 * i)) & 0xF];
}

void start(void)
{
    typedef int (WINAPI *fn_t)(int, int);
    fn_t f = (fn_t)GetProcAddress(GetModuleHandleA("kernel32.dll"), "WainemuFictionalApi");
    unsigned r = f ? (unsigned)f(1, 2) : 0xFFFFFFFF;
    int cmd = GetFileAttributesA("C:\\Windows\\System32\\cmd.exe") != INVALID_FILE_ATTRIBUTES;
    SYSTEMTIME st;
    GetSystemTime(&st);
    char msg[] = "fx-stub: r=???????? cmd=? year=????";
    hex8(msg + 11, r);
    msg[24] = '0' + cmd;
    msg[31] = '0' + st.wYear / 1000 % 10;
    msg[32] = '0' + st.wYear / 100 % 10;
    msg[33] = '0' + st.wYear / 10 % 10;
    msg[34] = '0' + st.wYear % 10;
    report("C:\\result_stub.txt", msg);
    ExitProcess(0);
}
