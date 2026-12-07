/* Fixture (a): plain API calls. A file, a registry value under the user's Run key, and an HTTP GET
   to a reserved (.invalid) host. Expected in an emulator's log: CreateFileA "C:\\fx_dropped.txt"
   with content "wainemu-fixture-file", RegSetValueExA "WainemuFixture" = "C:\\fx_dropped.txt",
   InternetOpenUrlA "http://fixture.wainemu.invalid/beacon?id=fx-apis", then result_apis.txt. */
#include "common.h"
#include <wininet.h>

void start(void)
{
    HANDLE h = CreateFileA("C:\\fx_dropped.txt", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    DWORD n;
    WriteFile(h, "wainemu-fixture-file", 21, &n, NULL);
    CloseHandle(h);

    HKEY k;
    if (RegCreateKeyExA(HKEY_CURRENT_USER, "Software\\Microsoft\\Windows\\CurrentVersion\\Run", 0, NULL,
                        0, KEY_SET_VALUE, NULL, &k, NULL) == ERROR_SUCCESS) {
        RegSetValueExA(k, "WainemuFixture", 0, REG_SZ, (const BYTE *)"C:\\fx_dropped.txt", 18);
        RegCloseKey(k);
    }

    HINTERNET net = InternetOpenA("wainemu-fixture-agent/1.0", INTERNET_OPEN_TYPE_DIRECT, NULL, NULL, 0);
    HINTERNET url = InternetOpenUrlA(net, "http://fixture.wainemu.invalid/beacon?id=fx-apis",
                                     "X-Fixture: apis\r\n", (DWORD)-1, INTERNET_FLAG_RELOAD, 0);
    char buf[64];
    DWORD got = 0;
    if (url) {
        InternetReadFile(url, buf, sizeof buf, &got);
        InternetCloseHandle(url);
    }
    InternetCloseHandle(net);
    report("C:\\result_apis.txt", "fx-apis: done");
    ExitProcess(0);
}
