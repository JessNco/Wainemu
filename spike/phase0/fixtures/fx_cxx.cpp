// Fixture (c, second half): structured exception unwinding. On x64 mingw-w64, C++ throw/catch goes
// through RaiseException -> the .pdata/.xdata personality routine -> RtlUnwindEx, i.e. the same
// table-based SEH machinery protectors abuse. Built with the normal CRT (static), so it also
// exercises CRT start-up. Expected: result_cxx.txt "fx-cxx: caught 42".
#include <windows.h>
#include <stdexcept>

static int thrower(int v)
{
    if (v > 0) throw std::runtime_error("fixture");
    return v;
}

int main()
{
    int got = 0;
    try { thrower(1); } catch (const std::exception &) { got = 42; }
    HANDLE h = CreateFileA("C:\\result_cxx.txt", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    const char *msg = got == 42 ? "fx-cxx: caught 42" : "fx-cxx: NOT caught";
    DWORD n;
    WriteFile(h, msg, lstrlenA(msg), &n, NULL);
    CloseHandle(h);
    OutputDebugStringA(msg);
    return 0;
}
