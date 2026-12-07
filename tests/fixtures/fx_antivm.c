/* Anti-VM and anti-emulator checks of the kind loaders make before they unpack. Each check that
   fails names itself; only if all pass does the fixture take its "real machine" branch.
   Expected under a believable machine profile: "fx-antivm: real machine". */
#include "common.h"
#include <intrin.h>

static int has(const char *s, const char *sub)
{
    for (; *s; s++) {
        const char *a = s, *b = sub;
        while (*a && *b && ((*a | 32) == (*b | 32))) { a++; b++; }
        if (!*b) return 1;
    }
    return 0;
}

static int eq(const char *a, const char *b)
{
    while (*a && (*a | 32) == (*b | 32)) { a++; b++; }
    return *a == 0 && *b == 0;
}

static void fail(const char *why)
{
    char msg[128] = "fx-antivm: emulator detected: ";
    int i = 30;
    while (*why && i < 126) msg[i++] = *why++;
    msg[i] = 0;
    report("C:\\result_antivm.txt", msg);
    ExitProcess(1);
}

void start(void)
{
    static const char *bad_users[] = {"speakeasy_user", "sandbox", "malware", "virus", "user", "test",
                                      "currentuser", "WDAGUtilityAccount", "John Doe", 0};
    static const char *bad_hosts[] = {"speakeasy_host", "SANDBOX", "WIN-VMWARE", "MALWARE", 0};
    char buf[256];
    DWORD n = sizeof buf;

    if (!GetUserNameA(buf, &n) || !buf[0]) fail("no user name");
    for (int i = 0; bad_users[i]; i++) if (eq(buf, bad_users[i])) fail("sandbox user name");
    n = sizeof buf;
    if (!GetComputerNameA(buf, &n) || !buf[0]) fail("no computer name");
    for (int i = 0; bad_hosts[i]; i++) if (eq(buf, bad_hosts[i])) fail("sandbox computer name");

    LANGID ui = GetUserDefaultUILanguage();
    if (ui == 0xFFFF || ui == 0) fail("invalid UI language");

    HKEY k;
    if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "HARDWARE\\DESCRIPTION\\System\\BIOS", 0, KEY_READ, &k) != ERROR_SUCCESS)
        fail("no BIOS key");
    DWORD type = 0, len = sizeof buf;
    buf[0] = 0;
    if (RegQueryValueExA(k, "SystemManufacturer", NULL, &type, (BYTE *)buf, &len) != ERROR_SUCCESS || !buf[0])
        fail("no SystemManufacturer");
    RegCloseKey(k);
    if (has(buf, "vmware") || has(buf, "virtualbox") || has(buf, "innotek") || has(buf, "qemu") || has(buf, "xen"))
        fail("VM BIOS vendor");

    int r[4];
    __cpuid(r, 1);
    if ((r[2] >> 31) & 1) fail("hypervisor bit");
    char brand[49] = {0};
    __cpuid((int *)(brand + 0), 0x80000002);
    __cpuid((int *)(brand + 16), 0x80000003);
    __cpuid((int *)(brand + 32), 0x80000004);
    if (has(brand, "qemu") || has(brand, "virtual") || has(brand, "Processor (")) fail("emulated CPU brand");

    DISPLAY_DEVICEA dd;
    dd.cb = sizeof dd;
    dd.DeviceString[0] = 0;
    if (!EnumDisplayDevicesA(NULL, 0, &dd, 0) || !dd.DeviceString[0]) fail("no display adapter");
    if (has(dd.DeviceString, "vmware") || has(dd.DeviceString, "virtualbox") || has(dd.DeviceString, "basic display"))
        fail("VM display adapter");

    MEMORYSTATUSEX ms;
    ms.dwLength = sizeof ms;
    if (!GlobalMemoryStatusEx(&ms) || ms.ullTotalPhys < 4ull * 1024 * 1024 * 1024) fail("little memory");

    if (GetFileAttributesA("C:\\Windows\\System32\\drivers\\VBoxMouse.sys") != INVALID_FILE_ATTRIBUTES)
        fail("VirtualBox driver file");
    if (GetFileAttributesA("C:\\fx_this_file_does_not_exist_8d1f.exe") != INVALID_FILE_ATTRIBUTES)
        fail("every file exists");
    if (IsDebuggerPresent()) fail("debugger");
    if (GetSystemMetrics(SM_CXSCREEN) < 1024) fail("small screen");

    report("C:\\result_antivm.txt", "fx-antivm: real machine");
    ExitProcess(0);
}
