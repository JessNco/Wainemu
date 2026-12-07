/* Sleeps for ten simulated minutes and checks that the clock moved by that much.
   Expected: "fx-sleep: slept" with GetTickCount64 advanced by at least 600000 ms, and the run takes
   far less than ten real minutes. */
#include "common.h"

void start(void)
{
    ULONGLONG t1 = GetTickCount64();
    Sleep(600000);
    ULONGLONG t2 = GetTickCount64();
    report("C:\\result_sleep.txt", (t2 - t1) >= 600000 ? "fx-sleep: slept" : "fx-sleep: clock did not move");
    ExitProcess(0);
}
