/* APIs the test case needed that the engine had no handler for (Phase 5). Each check prints one
   letter, upper case when the answer is what Windows gives:
   D NtSetInformationFile delete-disposition removes the file, S NtDelayExecution moves the clock,
   T NtQueryInformationThread(ThreadBasicInformation) succeeds, P GetLogicalProcessorInformation
   gives the profile's 8 cores, C CredEnumerateW finds nothing (ERROR_NOT_FOUND), B clipboard opens,
   U IsCharUpperW. Expected: "fx-apis2: DSTPCBU". */
#include "common.h"

typedef struct { LONG_PTR Status; ULONG_PTR Information; } IOSB;
typedef LONG (NTAPI *set_info_t)(HANDLE, IOSB *, PVOID, ULONG, ULONG);
typedef LONG (NTAPI *delay_t)(BOOLEAN, LARGE_INTEGER *);
typedef LONG (NTAPI *qit_t)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef BOOL (WINAPI *cred_t)(LPCWSTR, DWORD, DWORD *, void ***);
typedef BOOL (WINAPI *clip_t)(HWND);
typedef BOOL (WINAPI *upper_t)(WCHAR);

void start(void)
{
    char msg[] = "fx-apis2: dstpcbu";
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    HMODULE u32 = LoadLibraryA("user32.dll"), adv = LoadLibraryA("advapi32.dll");

    HANDLE h = CreateFileA("C:\\Users\\Public\\fx_selfdelete.tmp", GENERIC_WRITE | DELETE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    DWORD n;
    WriteFile(h, "x", 1, &n, NULL);
    IOSB io;
    BOOLEAN del = TRUE;
    LONG st = ((set_info_t)GetProcAddress(nt, "NtSetInformationFile"))(h, &io, &del, sizeof del, 13);
    CloseHandle(h);
    if (st == 0 && GetFileAttributesA("C:\\Users\\Public\\fx_selfdelete.tmp") == INVALID_FILE_ATTRIBUTES) msg[10] = 'D';

    ULONGLONG t1 = GetTickCount64();
    LARGE_INTEGER iv;
    iv.QuadPart = -100000000LL;   /* 10 s */
    ((delay_t)GetProcAddress(nt, "NtDelayExecution"))(FALSE, &iv);
    if (GetTickCount64() - t1 >= 10000) msg[11] = 'S';

    unsigned char tbi[48];
    ULONG rl = 0;
    if (((qit_t)GetProcAddress(nt, "NtQueryInformationThread"))(GetCurrentThread(), 0, tbi, sizeof tbi, &rl) == 0 && rl == 48)
        msg[12] = 'T';

    SYSTEM_LOGICAL_PROCESSOR_INFORMATION lpi[64];
    DWORD len = 0;
    GetLogicalProcessorInformation(NULL, &len);
    if (len <= sizeof lpi && GetLogicalProcessorInformation(lpi, &len)) {
        int cores = 0;
        for (DWORD i = 0; i < len / sizeof lpi[0]; i++) if (lpi[i].Relationship == RelationProcessorCore) cores++;
        if (cores == 8) msg[13] = 'P';
    }

    DWORD count = 5;
    void **creds = (void **)1;
    if (!((cred_t)GetProcAddress(adv, "CredEnumerateW"))(NULL, 0, &count, &creds) && GetLastError() == 1168 && count == 0)
        msg[14] = 'C';
    if (((clip_t)GetProcAddress(u32, "OpenClipboard"))(NULL)) msg[15] = 'B';
    upper_t up = (upper_t)GetProcAddress(u32, "IsCharUpperW");
    if (up(L'A') && !up(L'a')) msg[16] = 'U';
    report("C:\\result_apis2.txt", msg);
    ExitProcess(0);
}
