/* Threads as workers: start one, wait for it, read its exit code; start two more (one ends with
   ExitThread) and wait for both. Expected: "fx-threads: flag=1 code=7 exit=9 multi=2". */
#include "common.h"

static volatile LONG flag, multi;

static DWORD WINAPI worker(LPVOID arg)
{
    InterlockedExchange(&flag, (LONG)(LONG_PTR)arg);
    return 7;
}

static DWORD WINAPI quitter(LPVOID arg)
{
    InterlockedIncrement(&multi);
    ExitThread(9);
    return 0;
}

static DWORD WINAPI plain(LPVOID arg)
{
    InterlockedIncrement(&multi);
    return 0;
}

void start(void)
{
    HANDLE t = CreateThread(NULL, 0, worker, (LPVOID)1, 0, NULL);
    WaitForSingleObject(t, INFINITE);
    DWORD code = 0, exit9 = 0;
    GetExitCodeThread(t, &code);
    HANDLE two[2];
    two[0] = CreateThread(NULL, 0, quitter, NULL, 0, NULL);
    two[1] = CreateThread(NULL, 0, plain, NULL, 0, NULL);
    WaitForMultipleObjects(2, two, TRUE, INFINITE);
    GetExitCodeThread(two[0], &exit9);
    char msg[] = "fx-threads: flag=? code=? exit=? multi=?";
    msg[17] = '0' + flag;
    msg[24] = '0' + (char)code;
    msg[31] = '0' + (char)exit9;
    msg[39] = '0' + multi;
    report("C:\\result_threads.txt", msg);
    ExitProcess(0);
}
