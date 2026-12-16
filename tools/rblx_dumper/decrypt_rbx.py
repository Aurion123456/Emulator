# tools/rblx_dumper/decrypt_rbx.py
# Static .text decryptor for RobloxPlayerBeta.exe.dump.exe (TS=0x984b5ec6)
# Adapted for RobloxPlayerBeta.dll.dump.exe (ImageBase=0x7ff820610000)

import collections
import concurrent.futures
import math
import os
import struct
import time
import pefile
from unicorn import *
from unicorn.x86_const import *

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DUMP_DIR = os.path.join(BASE_DIR, 'out', 'dump_out')

Hyperion = os.path.join(DUMP_DIR, 'RobloxPlayerBeta.dll.dump.exe')
Client = os.path.join(DUMP_DIR, 'RobloxPlayerBeta.exe.dump.exe')
DecryptedOutput = os.path.join(DUMP_DIR, 'RobloxPlayerBeta.exe.decrypted.exe')
Misc = r'C:\Windows\System32\ntdll.dll'

# Hyperion RVAs (TS=0x22cc5364 / Client TS=0x984b5ec6)
Data = 0x10000
DataEnd = 0x54000
Tail = 0xf40000
KuedHandler = 0xab2a70
PageStateCheck = 0xad0927
RtlAlloc = 0x60fc13
RtlAlloc2 = 0x60fc19
Ret1 = 0x1000

# Client sections (RobloxPlayerBeta.exe.dump.exe)
ClientSize = 0x1000
Text = 0x1000
TextRva = 0x1000
TextSize = 0x6938b8c
TextEnd = 0x6939000
Size3 = 0x8000

# Emulation addresses matching the live dump
Dll = 0x7FF820610000
Exe = 0x7FF628C00000
Secret = 0x20321100000
PageTable = 0x2b180000000
Heap = 0x3000000000
Stack = 0x0000001000000000
Teb = 0x0000002000000000
Peb = 0x0000002000010000
Ldr = 0x0000002000011000
Ntdll = 0x7ff8fe2d0000
KuserShared = 0x7ffe0000


def CalcEntropy(PageBytes):
    Counts = collections.Counter(PageBytes)
    n = len(PageBytes)
    return -sum((c / n) * math.log2(c / n) for c in Counts.values())


def Emulation1(DecryptionArgs):
    BatchStart, BatchEnd = DecryptionArgs
    HyperionBytes = open(Hyperion, 'rb').read()
    Ravage = open(Client, 'rb').read()

    UcEngine = Uc(UC_ARCH_X86, UC_MODE_64)

    DllSize = (len(HyperionBytes) + 0xFFF) & ~0xFFF
    UcEngine.mem_map(Dll, DllSize)
    UcEngine.mem_write(Dll, HyperionBytes)

    UcEngine.mem_map(Exe, 0x7000000)
    UcEngine.mem_write(Exe, Ravage[:ClientSize])
    UcEngine.mem_write(Exe + TextRva, Ravage[Text:Text + TextSize])

    UcEngine.mem_map(Secret, 0x7000000)
    UcEngine.mem_write(Secret + TextRva, Ravage[Text:Text + TextSize])

    UcEngine.mem_map(Stack, 0x100000)
    Ravasp = Stack + 0x80000

    UcEngine.mem_map(Teb, 0x20000)
    UcEngine.mem_write(Teb + 0x08, struct.pack('<Q', Stack + 0x100000))
    UcEngine.mem_write(Teb + 0x10, struct.pack('<Q', Stack))
    UcEngine.mem_write(Teb + 0x30, struct.pack('<Q', Teb))
    UcEngine.mem_write(Teb + 0x60, struct.pack('<Q', Peb))
    UcEngine.mem_write(Peb + 0x10, struct.pack('<Q', Exe))
    UcEngine.mem_write(Peb + 0x18, struct.pack('<Q', Ldr))

    NtdllPe = pefile.PE(Misc, fast_load=False)
    NtdllImg = NtdllPe.get_memory_mapped_image(ImageBase=Ntdll)
    NtdllSz = (len(NtdllImg) + 0xFFF) & ~0xFFF
    UcEngine.mem_map(Ntdll, NtdllSz)
    UcEngine.mem_write(Ntdll, NtdllImg)

    Entry1, Entry2, Entry3, Head1 = Ldr + 0x100, Ldr + 0x200, Ldr + 0x300, Ldr + 0x10
    UcEngine.mem_write(Head1, struct.pack('<QQ', Entry1, Entry3))

    def WriteLdrEntry(Addr, Flink, Blink, Base, Size, Name):
        WideName = Name.encode('utf-16le')
        StrAddr = Addr + 0x80
        UcEngine.mem_write(StrAddr, WideName + b'\x00\x00')
        UcEngine.mem_write(Addr, struct.pack('<QQ', Flink, Blink))
        UcEngine.mem_write(Addr + 0x30, struct.pack('<Q', Base))
        UcEngine.mem_write(Addr + 0x40, struct.pack('<I', Size))
        UcEngine.mem_write(Addr + 0x58, struct.pack('<HHIQ', len(WideName), len(WideName) + 2, 0, StrAddr))

    WriteLdrEntry(Entry1, Entry2, Head1, Exe, 0xa1fa000, 'RobloxPlayerBeta.exe')
    WriteLdrEntry(Entry2, Entry3, Entry1, Dll, 0x1170000, 'RobloxPlayerBeta.dll')
    WriteLdrEntry(Entry3, Head1, Entry2, Ntdll, NtdllSz, 'ntdll.dll')

    UcEngine.mem_map(KuserShared, 0x1000)
    UcEngine.mem_write(KuserShared + 0x320, struct.pack('<Q', 123456))
    UcEngine.reg_write(UC_X86_REG_GS_BASE, Teb)

    UcEngine.mem_map(PageTable, 0x7000000)
    UcEngine.mem_map(Heap, 0x1000000)

    Heap1 = [Heap]
    MappedStubs = set()

    def HookUnmapped(UcInst, Access, Addr, Size, Value, UserArg):
        Page = Addr & ~0xFFF
        if Page not in MappedStubs:
            UcInst.mem_map(Page, 0x1000)
            if Access == UC_MEM_FETCH_UNMAPPED:
                UcInst.mem_write(Page, b'\xc3' * 0x1000)
            MappedStubs.add(Page)
        return True

    def HookSyscall(UcInst, UserArg):
        UcInst.reg_write(UC_X86_REG_RAX, 0)

    def HookAlloc(UcInst, Addr, Size, UserArg):
        ReqSize = UcInst.reg_read(UC_X86_REG_R8)
        AllocSize = (ReqSize + 0xFFF) & ~0xFFF
        AllocAddr = Heap1[0]
        Heap1[0] += AllocSize + 0x1000
        UcInst.mem_write(AllocAddr, b'\x00' * AllocSize)
        UcInst.reg_write(UC_X86_REG_RAX, AllocAddr)
        UcInst.reg_write(UC_X86_REG_RIP, Dll + RtlAlloc2)

    def HookExt(UcInst, Addr, Size, UserArg):
        CurRsp = UcInst.reg_read(UC_X86_REG_RSP)
        RetTo = struct.unpack('<Q', UcInst.mem_read(CurRsp, 8))[0]
        UcInst.reg_write(UC_X86_REG_RSP, CurRsp + 8)
        UcInst.reg_write(UC_X86_REG_RIP, RetTo)
        UcEngine.reg_write(UC_X86_REG_RAX, 0)

    UcEngine.hook_add(UC_HOOK_MEM_READ_UNMAPPED | UC_HOOK_MEM_WRITE_UNMAPPED | UC_HOOK_MEM_FETCH_UNMAPPED, HookUnmapped)
    UcEngine.hook_add(UC_HOOK_INSN, HookSyscall, None, 1, 0, UC_X86_INS_SYSCALL)
    UcEngine.hook_add(UC_HOOK_CODE, lambda UcInst, a, sz, ud: UcInst.reg_write(UC_X86_REG_R11, 1), None, Dll + PageStateCheck, Dll + PageStateCheck)
    UcEngine.hook_add(UC_HOOK_CODE, HookAlloc, None, Dll + RtlAlloc, Dll + RtlAlloc)
    UcEngine.hook_add(UC_HOOK_CODE, HookExt, None, Ntdll, Ntdll + NtdllSz)

    A2 = bytearray(0x4D0)
    struct.pack_into('<I', A2, 0x30, 0x10001F)
    struct.pack_into('<H', A2, 0x38, 0x33)
    struct.pack_into('<H', A2, 0x42, 0x2B)
    struct.pack_into('<I', A2, 0x44, 0x10202)
    struct.pack_into('<Q', A2, 0x98, Stack + 0x90000)

    A1 = bytearray(0x98)
    struct.pack_into('<II', A1, 0x00, 0xC0000005, 0)
    struct.pack_into('<I', A1, 0x18, 2)
    struct.pack_into('<Q', A1, 0x20, 8)

    RetAddr = Dll + Ret1
    DataSnap = HyperionBytes[Data:DataEnd]
    TailSnap = HyperionBytes[Tail:]

    for Rva in range(BatchStart, BatchEnd, Size3):
        # Skip 8-page chunk if all 8 pages are already decrypted (entropy <= 7.2)
        ChunkOrig = Ravage[Rva:min(Rva + Size3, TextEnd)]
        has_encrypted = any(
            CalcEntropy(ChunkOrig[p:p + 0x1000]) > 7.2
            for p in range(0, len(ChunkOrig), 0x1000)
            if len(ChunkOrig[p:p + 0x1000]) == 0x1000
        )
        if not has_encrypted:
            continue

        First16 = Ravage[Rva:Rva + 16]
        for Attempt in range(2):
            Heap1[0] = Heap
            UcEngine.mem_write(Dll + Data, DataSnap)
            UcEngine.mem_write(Dll + Tail, TailSnap)
            for Page in list(MappedStubs):
                UcEngine.mem_write(Page, b'\x00' * 0x1000)
            UcEngine.mem_write(Stack, b'\x00' * 0x100000)
            UcEngine.reg_write(UC_X86_REG_EFLAGS, 0x202)

            FaultVa = Exe + Rva
            struct.pack_into('<Q', A2, 0xF8, FaultVa)
            UcEngine.mem_write(Ravasp, bytes(A2))
            UcEngine.mem_write(Ravasp + 0x4D0, struct.pack('<IIII', 0xfffffb30, 0x4D0, 0xfffffb30, 0x4D0))
            struct.pack_into('<Q', A1, 0x10, FaultVa)
            struct.pack_into('<Q', A1, 0x28, FaultVa)
            UcEngine.mem_write(Ravasp + 0x4F0, bytes(A1))
            UcEngine.mem_write(Ravasp + 0x4F0 + 0xA0, struct.pack('<QQQQQ', FaultVa, 0x33, 0x10202, Stack + 0x90000, 0x2B))
            UcEngine.mem_write(Ravasp - 8, struct.pack('<Q', RetAddr))
            UcEngine.reg_write(UC_X86_REG_RSP, Ravasp - 8)
            UcEngine.reg_write(UC_X86_REG_RCX, Ravasp + 0x4F0)
            UcEngine.reg_write(UC_X86_REG_RDX, Ravasp)

            try:
                UcEngine.emu_start(Dll + KuedHandler, RetAddr, count=1000000)
            except UcError:
                pass
            if bytes(UcEngine.mem_read(Secret + Rva, 16)) != First16:
                break

    ChunkLen = min(BatchEnd, TextEnd) - BatchStart
    return BatchStart, bytes(UcEngine.mem_read(Secret + BatchStart, ChunkLen))


if __name__ == '__main__':
    StartTime = time.time()
    BatchSpan = Size3 * 200
    Batches = [(S, min(S + BatchSpan, TextEnd)) for S in range(TextRva, TextEnd, BatchSpan)]

    Ravage = bytearray(open(Client, 'rb').read())
    OrigCopy = bytes(Ravage)

    with concurrent.futures.ProcessPoolExecutor(max_workers=8) as Pool:
        for BatchStart, Chunk in Pool.map(Emulation1, Batches):
            CopyLen = min(len(Chunk), TextSize - (BatchStart - TextRva))
            # Merge per-page: only replace pages that were encrypted (> 7.2) in the original dump
            for Off in range(0, CopyLen, 0x1000):
                PageLen = min(0x1000, CopyLen - Off)
                if PageLen == 0x1000 and CalcEntropy(OrigCopy[BatchStart + Off:BatchStart + Off + 0x1000]) > 7.2:
                    Ravage[BatchStart + Off:BatchStart + Off + PageLen] = Chunk[Off:Off + PageLen]
            print(f'Decrypted Batch {BatchStart:#x} in {time.time() - StartTime:.1f}s', flush=True)

    # Pass 2: clean any remaining 8-page clusters (> 7.2) using isolated single-cluster emulation
    Missed = []
    for Rva in range(TextRva, TextEnd, Size3):
        EndRva = min(Rva + Size3, TextEnd)
        if any(CalcEntropy(Ravage[p:p + 0x1000]) > 7.2 for p in range(Rva, EndRva, 0x1000) if p + 0x1000 <= TextEnd):
            Missed.append((Rva, EndRva))

    if Missed:
        print(f'[*] Pass 2: retrying {len(Missed)} missed clusters...', flush=True)
        with concurrent.futures.ProcessPoolExecutor(max_workers=8) as Pool:
            for BatchStart, Chunk in Pool.map(Emulation1, Missed):
                CopyLen = min(len(Chunk), TextSize - (BatchStart - TextRva))
                for Off in range(0, CopyLen, 0x1000):
                    PageLen = min(0x1000, CopyLen - Off)
                    if PageLen == 0x1000 and CalcEntropy(Ravage[BatchStart + Off:BatchStart + Off + 0x1000]) > 7.2:
                        if CalcEntropy(Chunk[Off:Off + PageLen]) < CalcEntropy(Ravage[BatchStart + Off:BatchStart + Off + PageLen]):
                            Ravage[BatchStart + Off:BatchStart + Off + PageLen] = Chunk[Off:Off + PageLen]

    open(DecryptedOutput, 'wb').write(Ravage)

    EncryptedBefore = sum(1 for Off in range(TextRva, TextEnd, 0x1000) if CalcEntropy(OrigCopy[Off:Off + 0x1000]) > 7.2)
    EncryptedAfter = sum(1 for Off in range(TextRva, TextEnd, 0x1000) if CalcEntropy(Ravage[Off:Off + 0x1000]) > 7.2)
    TotalPages = (TextEnd - TextRva) // 0x1000
    print(f'Finished decrypting in {time.time() - StartTime:.1f}s!')
    print(f'Encrypted pages > 7.2: before={EncryptedBefore}/{TotalPages}, after={EncryptedAfter}/{TotalPages}')
