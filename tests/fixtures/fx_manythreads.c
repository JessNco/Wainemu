/* Many short-lived threads, the pattern of the standing test case's family: about 100 worker
   threads at start-up, then one 15-second watchdog thread per "request" (it times out unless the
   request finishes first and signals it). 220 threads in all, never more than about 100 alive at
   once. Each must start and end; the result counts them.
   Expected: "fx-manythreads: started=220 ended=220 watchdogs-fired=20". */
#include "common.h"

#define WORKERS 100
#define REQUESTS 120

static volatile LONG started, ended, fired;
static HANDLE go;

static DWORD WINAPI worker(LPVOID p)
{
    InterlockedIncrement(&started);
    WaitForSingleObject(go, INFINITE);
    InterlockedIncrement(&ended);
    return 0;
}

static DWORD WINAPI watchdog(LPVOID ev)
{
    InterlockedIncrement(&started);
    if (WaitForSingleObject((HANDLE)ev, 15000) == WAIT_TIMEOUT)
        InterlockedIncrement(&fired);
    InterlockedIncrement(&ended);
    return 0;
}

static void num(char **p, LONG v)
{
    char t[12]; int n = 0;
    do { t[n++] = '0' + v % 10; v /= 10; } while (v);
    while (n) *(*p)++ = t[--n];
}

void start(void)
{
    static HANDLE hs[WORKERS];
    go = CreateEventA(NULL, TRUE, FALSE, NULL);
    for (int i = 0; i < WORKERS; i++)
        hs[i] = CreateThread(NULL, 0, worker, NULL, 0, NULL);
    Sleep(10);
    SetEvent(go);
    WaitForMultipleObjects(64, hs, TRUE, INFINITE);
    WaitForMultipleObjects(WORKERS - 64, hs + 64, TRUE, INFINITE);
    for (int i = 0; i < WORKERS; i++) CloseHandle(hs[i]);
    for (int r = 0; r < REQUESTS; r++) {
        HANDLE done = CreateEventA(NULL, TRUE, FALSE, NULL);
        HANDLE w = CreateThread(NULL, 0, watchdog, done, 0, NULL);
        Sleep(r % 6 == 0 ? 16000 : 50);        /* every sixth "request" is slow: its watchdog fires */
        SetEvent(done);
        WaitForSingleObject(w, INFINITE);
        CloseHandle(w);
        CloseHandle(done);
    }
    char msg[96] = "fx-manythreads: started=", *p = msg + 24;
    num(&p, started);
    for (const char *s = " ended="; *s; ) *p++ = *s++;
    num(&p, ended);
    for (const char *s = " watchdogs-fired="; *s; ) *p++ = *s++;
    num(&p, fired);
    *p = 0;
    report("C:\\result_manythreads.txt", msg);
    ExitProcess(0);
}
