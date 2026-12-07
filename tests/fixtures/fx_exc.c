/* Fixture (c): exceptions used as control flow, the way protectors use them.
   1. A vectored handler catches an int3 and skips it (Rip += 1).
   2. The same handler catches a ud2 and skips it (Rip += 2).
   3. A deliberate write to address 0 is caught and execution is redirected (Rip = landing).
   4. The handler reads the debug registers from the CONTEXT (anti-debug probes do this).
   Each step bumps a counter only if the handler ran. Expected: result_exc.txt "fx-exc: 3/3 dr0=0". */
#include "common.h"

static volatile int hits;
static volatile DWORD64 seen_dr0 = 0xFFFF;
extern void landing(void);

static LONG CALLBACK handler(EXCEPTION_POINTERS *ep)
{
    CONTEXT *c = ep->ContextRecord;
    seen_dr0 = c->Dr0;
    switch (ep->ExceptionRecord->ExceptionCode) {
    case EXCEPTION_BREAKPOINT:       hits++; c->Rip += 1; return EXCEPTION_CONTINUE_EXECUTION;
    case EXCEPTION_ILLEGAL_INSTRUCTION: hits++; c->Rip += 2; return EXCEPTION_CONTINUE_EXECUTION;
    case EXCEPTION_ACCESS_VIOLATION: hits++; c->Rip = (DWORD64)landing; return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

void start(void)
{
    AddVectoredExceptionHandler(1, handler);
    __asm__ volatile("int3");
    __asm__ volatile("ud2");
    __asm__ volatile(
        "movq $0, %%rax\n\t"
        "movl $1, (%%rax)\n\t"      /* faults; the handler resumes at landing */
        "nop\n\t"
        ".globl landing\n"
        "landing:\n\t"
        "nop" ::: "rax", "memory");
    char msg[] = "fx-exc: ?/3 dr0=?";
    msg[8] = (char)('0' + hits);
    msg[16] = seen_dr0 == 0 ? '0' : 'X';
    report("C:\\result_exc.txt", msg);
    ExitProcess(0);
}
