/* Fixture (b): a self-unpacking stub. A small x64 function is stored XOR-encoded (key 0x5A),
   decoded into VirtualAlloc'd read/write memory, switched to read/execute with VirtualProtect and
   called. The payload calls Sleep(1234) through the pointer it is given and returns 0x1337.
   Known payload (decoded, 26 bytes):
     48 83 EC 28  48 89 C8  B9 D2 04 00 00  FF D0  B8 37 13 00 00  48 83 C4 28  C3  CC
   Expected in an emulator's log: VirtualAlloc, VirtualProtect(PAGE_EXECUTE_READ), Sleep(1234)
   called from the allocated region, then result_unpack.txt "fx-unpack: 0x1337". */
#include "common.h"

static const unsigned char enc[26] = {
    0x48^0x5A,0x83^0x5A,0xEC^0x5A,0x28^0x5A, 0x48^0x5A,0x89^0x5A,0xC8^0x5A,
    0xB9^0x5A,0xD2^0x5A,0x04^0x5A,0x00^0x5A,0x00^0x5A, 0xFF^0x5A,0xD0^0x5A,
    0xB8^0x5A,0x37^0x5A,0x13^0x5A,0x00^0x5A,0x00^0x5A, 0x48^0x5A,0x83^0x5A,0xC4^0x5A,0x28^0x5A,
    0xC3^0x5A, 0xCC^0x5A, 0xCC^0x5A };

typedef DWORD (*payload_t)(void (WINAPI *)(DWORD));

void start(void)
{
    unsigned char *p = VirtualAlloc(NULL, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    for (int i = 0; i < (int)sizeof enc; i++)
        p[i] = enc[i] ^ 0x5A;
    DWORD old;
    VirtualProtect(p, 0x1000, PAGE_EXECUTE_READ, &old);
    DWORD r = ((payload_t)p)(Sleep);
    report("C:\\result_unpack.txt", r == 0x1337 ? "fx-unpack: 0x1337" : "fx-unpack: WRONG");
    ExitProcess(0);
}
