/* Shared by the Phase 0 fixtures. Each fixture reports its outcome by writing a small marker file
   (result_<name>.txt) and calling OutputDebugStringA, so an emulator's file and API logs show it. */
#include <windows.h>

static void report(const char *file, const char *text)
{
    HANDLE h = CreateFileA(file, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    DWORD n = 0, len = 0;
    while (text[len]) len++;
    if (h != INVALID_HANDLE_VALUE) {
        WriteFile(h, text, len, &n, NULL);
        CloseHandle(h);
    }
    OutputDebugStringA(text);
}
