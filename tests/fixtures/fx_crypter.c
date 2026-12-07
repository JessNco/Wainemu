/* A crypter stub in miniature, built like the real ones: the inner program is stored encrypted,
   decrypted into a heap buffer, mapped by hand into VirtualAlloc memory (sections, relocations,
   imports), made executable, the heap copy is wiped and freed, and the entry point is called.
   Known answer: a dump equal to the file fx_inner.exe. */
#include "common.h"
#include "inner_blob.h"

void start(void)
{
    HANDLE heap = GetProcessHeap();
    unsigned char *buf = HeapAlloc(heap, 0, inner_len);
    for (unsigned int i = 0; i < inner_len; i++)
        buf[i] = inner_blob[i] ^ (unsigned char)(0xA7 + i * 31);

    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)buf;
    IMAGE_NT_HEADERS64 *nt = (IMAGE_NT_HEADERS64 *)(buf + dos->e_lfanew);
    SIZE_T size = nt->OptionalHeader.SizeOfImage;
    unsigned char *img = VirtualAlloc(NULL, size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    for (DWORD i = 0; i < nt->OptionalHeader.SizeOfHeaders; i++) img[i] = buf[i];
    IMAGE_SECTION_HEADER *sec = IMAGE_FIRST_SECTION(nt);
    for (int s = 0; s < nt->FileHeader.NumberOfSections; s++)
        for (DWORD i = 0; i < sec[s].SizeOfRawData; i++)
            img[sec[s].VirtualAddress + i] = buf[sec[s].PointerToRawData + i];

    ULONGLONG delta = (ULONGLONG)img - nt->OptionalHeader.ImageBase;
    IMAGE_DATA_DIRECTORY *rd = &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
    if (delta && rd->Size) {
        unsigned char *p = img + rd->VirtualAddress, *end = p + rd->Size;
        while (p < end) {
            IMAGE_BASE_RELOCATION *blk = (IMAGE_BASE_RELOCATION *)p;
            if (!blk->SizeOfBlock) break;
            WORD *e = (WORD *)(blk + 1);
            for (DWORD i = 0; i < (blk->SizeOfBlock - sizeof *blk) / 2; i++)
                if ((e[i] >> 12) == IMAGE_REL_BASED_DIR64)
                    *(ULONGLONG *)(img + blk->VirtualAddress + (e[i] & 0xFFF)) += delta;
            p += blk->SizeOfBlock;
        }
    }
    IMAGE_DATA_DIRECTORY *id = &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    for (IMAGE_IMPORT_DESCRIPTOR *d = (IMAGE_IMPORT_DESCRIPTOR *)(img + id->VirtualAddress); id->Size && d->Name; d++) {
        HMODULE m = LoadLibraryA((char *)(img + d->Name));
        ULONGLONG *thunk = (ULONGLONG *)(img + d->FirstThunk);
        ULONGLONG *orig = (ULONGLONG *)(img + (d->OriginalFirstThunk ? d->OriginalFirstThunk : d->FirstThunk));
        for (; *orig; orig++, thunk++)
            *thunk = (ULONGLONG)GetProcAddress(m, (char *)(img + *orig + 2));
    }
    DWORD old;
    VirtualProtect(img, size, PAGE_EXECUTE_READWRITE, &old);
    void (*entry)(void) = (void (*)(void))(img + nt->OptionalHeader.AddressOfEntryPoint);
    for (unsigned int i = 0; i < inner_len; i++) buf[i] = 0;
    HeapFree(heap, 0, buf);
    entry();
    ExitProcess(2);
}
