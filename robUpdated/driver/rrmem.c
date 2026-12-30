// rrmem - minimal read-only kernel memory accessor for the external ESP.
//
// Transport: one named section in \BaseNamedObjects, two auto-reset events and a
// single system thread. There is no DRIVER_OBJECT, no device object, no symbolic
// link, no \Driver entry, no unload routine and no callback.
//
// Why: the previous build created a real DRIVER_OBJECT with IoCreateDriver and
// put a \Device\IpHlpSvc device behind it. Against that build a match ended with
// Reason = 403 / E-0503 SecurityViolation within 7-12 minutes, while a payload
// that created nothing at all (rrprobe.sys) stayed clean for 15+ minutes. The
// device / driver-object surface was the trigger, not the unbacked image, so the
// transport is now shared memory the client opens by name plus a signal pair
// instead of IRPs. Layout, names and handshake: SHM-PROTOCOL.md.
//
// Design constraints:
//   * manually mapped (KDU via tools\kdu-map.ps1): DriverEntry ignores both
//     parameters and takes the same path whether it was handed a private pool
//     object or a real driver object;
//   * imports must resolve from ntoskrnl only (a manual mapper resolves those);
//   * no __try/__except: exception tables are not registered for mapped images,
//     so a fault would bugcheck instead of being caught;
//   * read-only: writes into a protected game are exactly what integrity checks
//     look for, and the ESP does not need them.

#include <ntifs.h>
#include <ntddk.h>
#include "names.h"      // seeded names: section, events, magic, op codes

#ifdef RR_DEBUG
#define RR_DBG(...) DbgPrint(__VA_ARGS__)
#else
#define RR_DBG(...) ((VOID)0)
#endif

// Pool tag for everything this driver allocates. Derived from the seed's magic
// value so the bytes are printable and there is no fixed 'tag' to recognise.
#define RR_TAG ((ULONG)( \
    (ULONG)('A' + ((RR_MAGIC >>  0) & 0x0F)) | \
    ((ULONG)('A' + ((RR_MAGIC >>  4) & 0x0F)) << 8) | \
    ((ULONG)('A' + ((RR_MAGIC >>  8) & 0x0F)) << 16) | \
    ((ULONG)('A' + ((RR_MAGIC >> 12) & 0x0F)) << 24)))

#define RR_MAX_READ     0x100000
#define RR_MAX_NAME     56
#define RR_MAX_REGIONS  24

typedef struct _RR_READ_REQ
{
    ULONG   Magic;
    ULONG   Pid;
    ULONG   Size;
    ULONG   Reserved;
    ULONG64 Address;
} RR_READ_REQ;

typedef struct _RR_MOD_REQ
{
    ULONG   Magic;
    ULONG   Pid;
    USHORT  NameChars;
    WCHAR   Name[RR_MAX_NAME];
} RR_MOD_REQ;

typedef struct _RR_MOD_RESP
{
    ULONG64 Base;
    ULONG64 Size;
} RR_MOD_RESP;

typedef struct _RR_REGION_REQ
{
    ULONG   Magic;
    ULONG   Pid;
    ULONG64 Start;
} RR_REGION_REQ;

typedef struct _RR_REGION
{
    ULONG64 Base;
    ULONG64 Size;
    ULONG   Protect;
    ULONG   Type;
    ULONG   State;
    ULONG   Reserved;
} RR_REGION;

typedef struct _RR_REGION_RESP
{
    ULONG     Count;
    ULONG     Reserved;
    RR_REGION Entries[RR_MAX_REGIONS];
} RR_REGION_RESP;

// --- image concealment -----------------------------------------------------
//
// The manual mapper allocates the image from the big pool. kdmapper tagged that
// allocation 'EtwB' (a legitimate ETW buffer tag), which makes it blend into the
// pool table; the tag KDU uses has not been checked yet. What still stands out
// from the pool table is the PE header: an MZ/PE pair at the start of a nonpaged
// allocation that belongs to no loaded module. Scanners find manually mapped
// drivers exactly that way.
//
// So: enumerate the big pool, keep the allocations that actually start with a
// PE image, are not backed by any module, and wipe the first page. The code
// pages stay where they are, so this driver keeps working; only the thing that
// makes the mapping recognisable disappears.

#define RR_WIPED_MAX      16
#define RR_BIGPOOL_TAG    0x42777445u   // 'EtwB'

typedef struct _RR_WIPED
{
    ULONG64 Va;
    ULONG64 Size;
    ULONG   Tag;
    ULONG   Reserved;
} RR_WIPED;

typedef struct _RR_STEALTH_RESP
{
    ULONG64 SelfBase;
    ULONG   Count;
    ULONG   Reserved;
    ULONG   QueryStatus;
    ULONG   PoolCount;
    ULONG   Candidates;
    ULONG   NameDigit;
    ULONG   MzCount;
    ULONG   ValidCount;
    ULONG   UnbackedCount;
    ULONG   SelfMagic;
    ULONG   SelfValid;
    ULONG   Pad;
    ULONG   Pad2;
    ULONG64 SelfWords[8];
    RR_WIPED Entries[RR_WIPED_MAX];
} RR_STEALTH_RESP;

typedef struct _RR_BIGPOOL_ENTRY
{
    ULONG64 Va;
    ULONG64 Size;
    ULONG   Tag;
    ULONG   Reserved;
} RR_BIGPOOL_ENTRY;

typedef struct _RR_BIGPOOL_INFO
{
    ULONG            Count;
    ULONG            Reserved;
    RR_BIGPOOL_ENTRY Entry[1];
} RR_BIGPOOL_INFO;

static RR_STEALTH_RESP gStealth;

// --- shared-memory transport ------------------------------------------------
//
// One section, two events, one thread. The names come from SHM-PROTOCOL.md and
// are the whole object-namespace surface. Nothing here is registered with the
// I/O manager, so there is nothing for a namespace walk to compare against
// PsLoadedModuleList and nothing to attach an IRP to.

// Section and event names come from gen\names.h (driver\seed.ps1), not from
// here: no literal name is ever baked into the image twice.

#define RR_SHM_VERSION      1
#define RR_SHM_HEADER_SIZE  0x40
#define RR_SHM_BUFFER_SIZE  0x100000
#define RR_SHM_SIZE         (RR_SHM_HEADER_SIZE + RR_SHM_BUFFER_SIZE)   // 0x101000

typedef struct _RR_SHM
{
    ULONG   Magic;        // 0x00  seed-derived handshake token (names.h)
    LONG    RequestSeq;   // 0x04  client increments to post a request
    LONG    ResponseSeq;  // 0x08  driver writes RequestSeq when the reply is ready
    ULONG   Op;           // 0x0C  see op codes
    ULONG   Pid;          // 0x10  target process id
    ULONG   InLen;        // 0x14  request payload bytes in Buffer
    ULONG   OutLen;       // 0x18  response payload bytes in Buffer
    LONG    Status;       // 0x1C  NTSTATUS of the operation
    ULONG64 Address;      // 0x20  target virtual address (op specific)
    ULONG64 Param;        // 0x28  reserved, must be 0
    ULONG   Flags;        // 0x30  reserved, must be 0
    ULONG   Version;      // 0x34  protocol version = 1
    ULONG64 DriverBase;   // 0x38  image base, informational, set once at init
    UCHAR   Buffer[1];    // 0x40  request input and response output
} RR_SHM;

// The layout the client parses is fixed by SHM-PROTOCOL.md. If any of these
// trips, the header changed shape and the client would silently misread fields.
C_ASSERT(FIELD_OFFSET(RR_SHM, Magic) == 0x00);
C_ASSERT(FIELD_OFFSET(RR_SHM, RequestSeq) == 0x04);
C_ASSERT(FIELD_OFFSET(RR_SHM, ResponseSeq) == 0x08);
C_ASSERT(FIELD_OFFSET(RR_SHM, Op) == 0x0C);
C_ASSERT(FIELD_OFFSET(RR_SHM, Pid) == 0x10);
C_ASSERT(FIELD_OFFSET(RR_SHM, InLen) == 0x14);
C_ASSERT(FIELD_OFFSET(RR_SHM, OutLen) == 0x18);
C_ASSERT(FIELD_OFFSET(RR_SHM, Status) == 0x1C);
C_ASSERT(FIELD_OFFSET(RR_SHM, Address) == 0x20);
C_ASSERT(FIELD_OFFSET(RR_SHM, Param) == 0x28);
C_ASSERT(FIELD_OFFSET(RR_SHM, Flags) == 0x30);
C_ASSERT(FIELD_OFFSET(RR_SHM, Version) == 0x34);
C_ASSERT(FIELD_OFFSET(RR_SHM, DriverBase) == 0x38);
C_ASSERT(FIELD_OFFSET(RR_SHM, Buffer) == RR_SHM_HEADER_SIZE);

// Op codes are seed-derived (gen\names.h), so the switch carries no fixed
// constants of its own.

static HANDLE   gSectionHandle;
static PVOID    gSectionObject;     // referenced SECTION, kept for the boot
static HANDLE   gReqEventHandle;
static HANDLE   gRspEventHandle;
static PKEVENT  gReqEvent;
static PKEVENT  gRspEvent;
static RR_SHM*  gShm;

#ifdef __cplusplus
extern "C" {
#endif

extern CHAR __ImageBase;

NTSTATUS DriverEntry(PDRIVER_OBJECT drv, PUNICODE_STRING regPath);   // used by RrConcealImages

NTSYSAPI PVOID NTAPI RtlPcToFileHeader(_In_ PVOID PcValue, _Out_ PVOID* BaseOfImage);

NTSYSCALLAPI NTSTATUS NTAPI ZwQuerySystemInformation(_In_ ULONG SystemInformationClass,
                                                     _Inout_ PVOID SystemInformation,
                                                     _In_ ULONG SystemInformationLength,
                                                     _Out_opt_ PULONG ReturnLength);

// System-space view of a section: same VA in every process context. Declared
// here because some WDK header revisions hide it behind a private guard.
// Both take a SECTION OBJECT (not a handle) - see RrCreateObjects.
NTSYSAPI NTSTATUS NTAPI MmMapViewInSystemSpace(_In_ PVOID Section,
                                              _Out_ PVOID* MappedBase,
                                              _Inout_ PSIZE_T ViewSize);
NTSYSAPI NTSTATUS NTAPI MmUnmapViewInSystemSpace(_In_ PVOID MappedBase);

#ifdef __cplusplus
}
#endif

// x64 PEB / loader layout, spelled out so we do not depend on WDK header
// variations between kit versions.
typedef struct _RR_UNICODE_STRING
{
    USHORT Length;
    USHORT MaximumLength;
    PWCHAR Buffer;
} RR_UNICODE_STRING;

typedef struct _RR_LDR_ENTRY
{
    LIST_ENTRY        InLoadOrderLinks;      // 0x00
    LIST_ENTRY        InMemoryOrderLinks;    // 0x10
    LIST_ENTRY        InInitOrderLinks;      // 0x20
    ULONG64           DllBase;               // 0x30
    ULONG64           EntryPoint;            // 0x38
    ULONG             SizeOfImage;           // 0x40
    ULONG             Reserved;              // 0x44
    RR_UNICODE_STRING FullDllName;           // 0x48
    RR_UNICODE_STRING BaseDllName;           // 0x58
} RR_LDR_ENTRY;

#define RR_PEB_LDR          0x18
#define RR_LDR_INMEM_LIST   0x20
#define RR_LDR_ENTRY_OFF    0x10

#ifdef __cplusplus
extern "C" {
#endif

NTSYSAPI PVOID NTAPI PsGetProcessPeb(_In_ PEPROCESS Process);
NTSYSAPI NTSTATUS NTAPI MmCopyVirtualMemory(_In_ PEPROCESS SourceProcess, _In_ PVOID SourceAddress,
                                           _In_ PEPROCESS TargetProcess, _Out_ PVOID TargetAddress,
                                           _In_ SIZE_T BufferSize, _In_ KPROCESSOR_MODE PreviousMode,
                                           _Out_ PSIZE_T ReturnSize);

#define RR_CURRENT_PROCESS ((HANDLE)(LONG_PTR)-1)
#define RR_USER_TOP        0x7FFFFFFF0000ULL

#ifdef __cplusplus
}
#endif

// --- small helpers ---------------------------------------------------------

// Cheap kernel-side randomness: xorshift seeded from the system clock and the
// address of a global, so two boot-time runs do not look identical. Nothing
// here is security-critical, it only breaks fixed timings and allocations.
static ULONG gRandState;

static ULONG RrRand(VOID)
{
    LARGE_INTEGER now;
    ULONG x;

    if (gRandState == 0)
    {
        KeQuerySystemTime(&now);
        gRandState = (ULONG)(now.QuadPart ^ (now.QuadPart >> 32) ^ (ULONG)(ULONG_PTR)&gStealth) | 1u;
    }
    x = gRandState;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    gRandState = x;
    return x;
}

static ULONG RrRandRange(ULONG lo, ULONG hi)
{
    if (hi <= lo)
        return lo;
    return lo + (RrRand() % (hi - lo + 1));
}

static NTSTATUS RrCopyFrom(PEPROCESS src, ULONG64 addr, PVOID dst, ULONG size)
{
    SIZE_T done = 0;
    NTSTATUS st;

    if (src == NULL || addr == 0 || size == 0)
        return STATUS_INVALID_PARAMETER;

    // Only user-space addresses are ever needed here. Keeping the target range
    // below MmUserProbeAddress also keeps a bogus request away from kernel VAs.
    if (addr >= (ULONG64)(ULONG_PTR)MmUserProbeAddress)
        return STATUS_INVALID_ADDRESS;

    st = MmCopyVirtualMemory(src, (PVOID)(ULONG_PTR)addr, PsGetCurrentProcess(), dst, size,
                             KernelMode, &done);
    if (!NT_SUCCESS(st))
        return st;
    return (done == size) ? STATUS_SUCCESS : STATUS_PARTIAL_COPY;
}

static WCHAR RrUpper(WCHAR c)
{
    if (c >= L'a' && c <= L'z') return (WCHAR)(c - L'a' + L'A');
    return c;
}

static BOOLEAN RrNameEquals(const WCHAR* a, USHORT aLen, const WCHAR* b, USHORT bLen)
{
    USHORT i;

    if (aLen != bLen) return FALSE;
    for (i = 0; i < aLen; i++)
        if (RrUpper(a[i]) != RrUpper(b[i])) return FALSE;
    return TRUE;
}

// --- request handlers ------------------------------------------------------

static NTSTATUS RrRead(ULONG pid, ULONG64 address, ULONG size, PVOID out, ULONG outLen)
{
    NTSTATUS st;
    PEPROCESS proc = NULL;

    if (size == 0 || size > outLen || size > RR_MAX_READ)
        return STATUS_BUFFER_TOO_SMALL;

    st = PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)pid, &proc);
    if (!NT_SUCCESS(st))
        return st;

    st = RrCopyFrom(proc, address, out, size);
    ObDereferenceObject(proc);
    return st;
}

static NTSTATUS RrModule(ULONG pid, const WCHAR* name, USHORT nameLen, RR_MOD_RESP* resp)
{
    NTSTATUS st;
    PEPROCESS proc = NULL;
    ULONG64 peb = 0, ldr = 0, node = 0, head = 0;
    ULONG guard = 0;

    if (nameLen == 0 || nameLen > RR_MAX_NAME)
        return STATUS_INVALID_PARAMETER;

    st = PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)pid, &proc);
    if (!NT_SUCCESS(st))
        return st;

    peb = (ULONG64)(ULONG_PTR)PsGetProcessPeb(proc);
    if (peb == 0) { st = STATUS_NOT_FOUND; goto done; }

    st = RrCopyFrom(proc, peb + RR_PEB_LDR, &ldr, sizeof(ldr));
    if (!NT_SUCCESS(st) || ldr == 0) { st = STATUS_NOT_FOUND; goto done; }

    st = RrCopyFrom(proc, ldr + RR_LDR_INMEM_LIST, &node, sizeof(node));
    if (!NT_SUCCESS(st) || node == 0) { st = STATUS_NOT_FOUND; goto done; }
    head = node;

    for (guard = 0; guard < 512; guard++)
    {
        RR_LDR_ENTRY entry;
        WCHAR entryName[RR_MAX_NAME];
        USHORT chars;

        st = RrCopyFrom(proc, node - RR_LDR_ENTRY_OFF, &entry, sizeof(entry));
        if (!NT_SUCCESS(st)) { st = STATUS_NOT_FOUND; goto done; }

        chars = (USHORT)(entry.BaseDllName.Length / sizeof(WCHAR));
        if (chars > 0 && chars <= RR_MAX_NAME && entry.DllBase != 0)
        {
            st = RrCopyFrom(proc, (ULONG64)(ULONG_PTR)entry.BaseDllName.Buffer,
                            entryName, entry.BaseDllName.Length);
            if (NT_SUCCESS(st) && RrNameEquals(entryName, chars, name, nameLen))
            {
                resp->Base = entry.DllBase;
                resp->Size = entry.SizeOfImage;
                st = STATUS_SUCCESS;
                goto done;
            }
        }

        node = (ULONG64)(ULONG_PTR)entry.InMemoryOrderLinks.Flink;
        if (node == 0 || node == head) break;
    }

    st = STATUS_NOT_FOUND;

done:
    ObDereferenceObject(proc);
    return st;
}

static NTSTATUS RrRegions(ULONG pid, ULONG64 start, RR_REGION_RESP* resp)
{
    PEPROCESS proc = NULL;
    KAPC_STATE apc;
    NTSTATUS st;
    ULONG64 addr = (start != 0) ? start : 0x10000ULL;
    ULONG spins = 0;

    st = PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)pid, &proc);
    if (!NT_SUCCESS(st))
        return st;

    resp->Count = 0;
    resp->Reserved = 0;

    KeStackAttachProcess(proc, &apc);

    while (resp->Count < RR_MAX_REGIONS && addr >= 0x10000ULL && addr < RR_USER_TOP && spins++ < 2000)
    {
        MEMORY_BASIC_INFORMATION mbi;
        SIZE_T ret = 0;
        ULONG64 next;

        st = ZwQueryVirtualMemory(RR_CURRENT_PROCESS, (PVOID)(ULONG_PTR)addr, MemoryBasicInformation,
                                  &mbi, sizeof(mbi), &ret);
        if (!NT_SUCCESS(st) || mbi.RegionSize == 0)
        {
            next = (addr & ~0xFFFULL) + 0x1000ULL;
        }
        else
        {
            RR_REGION* e = &resp->Entries[resp->Count++];
            e->Base = (ULONG64)(ULONG_PTR)mbi.BaseAddress;
            e->Size = mbi.RegionSize;
            e->Protect = mbi.Protect;
            e->Type = mbi.Type;
            e->State = mbi.State;
            e->Reserved = 0;
            next = e->Base + e->Size;
        }

        if (next <= addr) break;
        addr = next;
    }

    KeUnstackDetachProcess(&apc);
    ObDereferenceObject(proc);
    return STATUS_SUCCESS;
}

// Returns TRUE when va starts with a plausible PE image, and its SizeOfImage.
static BOOLEAN RrPeImageAt(ULONG64 va, PULONG64 sizeOfImage)
{
    ULONG lfanew;
    ULONG sizeImg;
    USHORT sections;
    PVOID owner = NULL;

    if ((va & 0xFFF) != 0 || va == 0)
        return FALSE;
    if (!MmIsAddressValid((PVOID)(ULONG_PTR)va))
        return FALSE;
    if (*(USHORT*)(ULONG_PTR)va != 0x5A4D)                       // 'MZ'
        return FALSE;

    lfanew = *(ULONG*)(ULONG_PTR)(va + 0x3C);
    if (lfanew < 0x40 || lfanew > 0x200)
        return FALSE;
    if (*(ULONG*)(ULONG_PTR)(va + lfanew) != 0x00004550)         // 'PE\0\0'
        return FALSE;

    sections = *(USHORT*)(ULONG_PTR)(va + lfanew + 6);
    sizeImg = *(ULONG*)(ULONG_PTR)(va + lfanew + 0x50);
    if (sections == 0 || sections > 24)
        return FALSE;
    if (sizeImg < 0x1000 || sizeImg > 0x400000)
        return FALSE;

    // A real module is described by PsLoadedModuleList, and this helper consults
    // it. Anything it cannot attribute is exactly what the scanner looks for.
    RtlPcToFileHeader((PVOID)(ULONG_PTR)va, &owner);
    if (owner != NULL)
        return FALSE;

    *sizeOfImage = sizeImg;
    return TRUE;
}

// Wipe the PE header of every unbacked image sitting in the big pool. Costs one
// pool-table query at driver init; the code pages are untouched.
static VOID RrConcealImages(VOID)
{
    return;                             // off while debugging
    ULONG len = 0x400000;
    PVOID info = NULL;
    NTSTATUS st = STATUS_SUCCESS;
    ULONG attempt, i;
    RR_BIGPOOL_INFO* bi;

    gStealth.SelfBase = (ULONG64)(ULONG_PTR)&__ImageBase;
    gStealth.Count = 0;
    gStealth.NameDigit = 0;              // no per-name suffix any more
    gStealth.QueryStatus = 0xE0000001;   // "never reached the query" marker
    gStealth.SelfValid = MmIsAddressValid((PVOID)(ULONG_PTR)&__ImageBase) ? 1u : 0u;
    gStealth.SelfMagic = (ULONG)*(USHORT*)(ULONG_PTR)&__ImageBase;
    if (gStealth.SelfValid != 0)
    {
        ULONG w;
        for (w = 0; w < 8; w++)
            gStealth.SelfWords[w] = *(ULONG64*)(ULONG_PTR)((ULONG64)(ULONG_PTR)&__ImageBase + w * 8);
    }

    for (attempt = 0; attempt < 4; attempt++)
    {
        info = ExAllocatePoolWithTag(NonPagedPool, len, RR_TAG);
        if (info == NULL)
            return;
        st = ZwQuerySystemInformation(0x42 /*SystemBigPoolInformation*/, info, len, &len);
        gStealth.QueryStatus = (ULONG)st;
        if (st == STATUS_INFO_LENGTH_MISMATCH)
        {
            ExFreePoolWithTag(info, RR_TAG);
            info = NULL;
            len += 0x200000;
            continue;
        }
        break;
    }

    if (info == NULL || !NT_SUCCESS(st))
    {
        gStealth.QueryStatus = (ULONG)st;
        if (info != NULL) ExFreePoolWithTag(info, RR_TAG);
        return;
    }

    bi = (RR_BIGPOOL_INFO*)info;
    gStealth.QueryStatus = 0;
    gStealth.PoolCount = bi->Count;
    for (i = 0; i < bi->Count && gStealth.Count < RR_WIPED_MAX; i++)
    {
        RR_BIGPOOL_ENTRY* e = &bi->Entry[i];
        ULONG64 va, sizeImg = 0;

        if (e->Size < 0x2000 || e->Size > 0x400000) continue;
        if ((e->Tag & 0x00FFFFFFu) != (RR_BIGPOOL_TAG & 0x00FFFFFFu)) continue;
        if (e->Va == 0) continue;
        gStealth.Candidates++;

        // The pool table reports the block one byte past its base for these
        // allocations; page-aligning gets us back to the image start.
        va = (e->Va - 1) & ~0xFFFULL;
        if (!MmIsAddressValid((PVOID)(ULONG_PTR)va)) continue;
        gStealth.ValidCount++;
        if (*(USHORT*)(ULONG_PTR)va == 0x5A4D) gStealth.MzCount++;
        if (!RrPeImageAt(va, &sizeImg)) continue;
        gStealth.UnbackedCount++;

        // Never wipe the page our own entry point sits in: it is still executing
        // there when DriverEntry returns, so the page is left in place.
        if (va == (ULONG64)(ULONG_PTR)&__ImageBase &&
            (ULONG64)(ULONG_PTR)&DriverEntry - va < 0x1000)
        {
            gStealth.Entries[gStealth.Count].Va = va;
            gStealth.Entries[gStealth.Count].Size = sizeImg;
            gStealth.Entries[gStealth.Count].Tag = e->Tag;
            gStealth.Entries[gStealth.Count].Reserved = 1;   // skipped, page kept
            gStealth.Count++;
            continue;
        }

        RtlZeroMemory((PVOID)(ULONG_PTR)va, 0x1000);

        gStealth.Entries[gStealth.Count].Va = va;
        gStealth.Entries[gStealth.Count].Size = sizeImg;
        gStealth.Entries[gStealth.Count].Tag = e->Tag;
        gStealth.Entries[gStealth.Count].Reserved = 0;
        gStealth.Count++;
    }

    ExFreePoolWithTag(info, RR_TAG);
}

// --- orphaning (DISABLED, do not re-enable) -----------------------------------
//
// This used to delete the DRIVER_OBJECT behind a mapped image so that only the
// pool allocation holding the code was left. Running it once bugchecked the host:
//
//   IoDeleteDriver() on a manually mapped driver frees the object while the I/O
//   manager still holds references to it (the device object chain, any open file
//   object, PDEVICE_OBJECT->DriverObject from every IRP that was ever queued),
//   and the following ObDereferenceObject() is a straight use-after-free on top
//   of that. The result is pool corruption, not a clean STATUS_*, and the host
//   went down with it.
//
// The object graph is owned by the I/O manager, not by the mapper, so the idea is
// dead. It is also moot now: this transport creates no driver object and no
// device, so there is nothing to orphan. The op is kept so old clients get a
// defined answer instead of a bogus one.

static NTSTATUS RrOrphan(ULONG digit)
{
    UNREFERENCED_PARAMETER(digit);
    return STATUS_NOT_IMPLEMENTED;
}

// --- section / event setup ---------------------------------------------------

static BOOLEAN RrInitNullDacl(SECURITY_DESCRIPTOR* sd)
{
    NTSTATUS st;

    st = RtlCreateSecurityDescriptor(sd, SECURITY_DESCRIPTOR_REVISION);
    if (!NT_SUCCESS(st))
        return FALSE;

    // A present DACL with a NULL list grants everyone full access. The client is
    // elevated but not SYSTEM, and it must be able to open all three objects.
    st = RtlSetDaclSecurityDescriptor(sd, TRUE, NULL, FALSE);
    if (!NT_SUCCESS(st))
        return FALSE;

    return TRUE;
}

static NTSTATUS RrCreateObjects(VOID)
{
    SECURITY_DESCRIPTOR sd;
    OBJECT_ATTRIBUTES oa;
    UNICODE_STRING name;
    LARGE_INTEGER maxSize;
    SIZE_T viewSize;
    PVOID base;
    PVOID sectionObj;
    HANDLE hSection = NULL;
    HANDLE hReq = NULL;
    HANDLE hRsp = NULL;
    NTSTATUS st;

    if (!RrInitNullDacl(&sd))
        return STATUS_INVALID_SECURITY_DESCR;

    // One set of attributes for all three objects: same descriptor, same flags.
    // OBJ_KERNEL_HANDLE keeps the handles in the kernel table, so they cannot be
    // closed when the user process the mapper happened to run DriverEntry in
    // exits; the
    // names stay in \BaseNamedObjects either way, which is what the client opens.
    RtlZeroMemory(&oa, sizeof(oa));
    oa.Length = sizeof(oa);
    oa.RootDirectory = NULL;
    oa.Attributes = OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE;
    oa.SecurityDescriptor = &sd;
    oa.SecurityQualityOfService = NULL;

    RtlInitUnicodeString(&name, RR_SECTION_NAME);
    oa.ObjectName = &name;

    maxSize.QuadPart = RR_SHM_SIZE;
    st = ZwCreateSection(&hSection, SECTION_ALL_ACCESS, &oa, &maxSize,
                         PAGE_READWRITE, SEC_COMMIT, NULL);
    if (!NT_SUCCESS(st))
        return st;

    // System space, not the current process. A manual mapper runs DriverEntry in the
    // mapper's user-process context (it reaches the kernel through a vulnerable
    // driver's IOCTL), while the server thread runs in the System process: a
    // view mapped into the current process would be invisible there and the
    // first header access in RrThreadRoutine would fault with no SEH to catch
    // it. A system-space view has the same VA in every context.
    //
    // MmMapViewInSystemSpace takes a SECTION OBJECT, not the handle. Passing the
    // handle makes it dereference a small handle value as a pointer, and that is
    // exactly the 0x50 the host took: fault address 0xffffffff80002920 was the
    // OBJ_KERNEL_HANDLE value itself. Reference the object first.
    sectionObj = NULL;
    // No object type argument: MmSectionObjectType is not exported by this
    // kernel (a mapper would resolve the import to garbage, and the type check
    // then fails with STATUS_OBJECT_TYPE_MISMATCH). A NULL type only references
    // the handle without validating what it points at, which is all we need -
    // we created the handle ourselves one call earlier as a section.
    st = ObReferenceObjectByHandle(hSection, SECTION_ALL_ACCESS, NULL,
                                   KernelMode, &sectionObj, NULL);
    if (!NT_SUCCESS(st))
    {
        ZwClose(hSection);
        return st;
    }

    base = NULL;
    viewSize = RR_SHM_SIZE;                       // 0 = map the whole section
    st = MmMapViewInSystemSpace(sectionObj, &base, &viewSize);
    if (!NT_SUCCESS(st))
    {
        ObDereferenceObject(sectionObj);
        ZwClose(hSection);
        return st;
    }
    if (base == NULL || viewSize < RR_SHM_SIZE)
    {
        MmUnmapViewInSystemSpace(base);
        ObDereferenceObject(sectionObj);
        ZwClose(hSection);
        return STATUS_INVALID_PARAMETER;
    }

    gSectionObject = sectionObj;        // stays referenced for the boot

    gSectionHandle = hSection;
    gShm = (RR_SHM*)base;
    RtlZeroMemory(gShm, RR_SHM_SIZE);
    gShm->Magic = RR_MAGIC;
    gShm->Version = RR_SHM_VERSION;
    gShm->DriverBase = (ULONG64)(ULONG_PTR)&__ImageBase;
    gShm->RequestSeq = 0;
    gShm->ResponseSeq = 0;

    RtlInitUnicodeString(&name, RR_REQ_EVENT_NAME);
    oa.ObjectName = &name;
    st = ZwCreateEvent(&hReq, EVENT_ALL_ACCESS, &oa, SynchronizationEvent, FALSE);
    if (!NT_SUCCESS(st))
    {
        ZwClose(hSection);
        return st;
    }

    RtlInitUnicodeString(&name, RR_RSP_EVENT_NAME);
    oa.ObjectName = &name;
    st = ZwCreateEvent(&hRsp, EVENT_ALL_ACCESS, &oa, SynchronizationEvent, FALSE);
    if (!NT_SUCCESS(st))
    {
        ZwClose(hReq);
        ZwClose(hSection);
        return st;
    }

    // Handles have to stay open: closing the last one deletes the name from the
    // object namespace and the client could no longer open it. The object
    // pointers are what the thread waits on and sets.
    gReqEventHandle = hReq;
    gRspEventHandle = hRsp;

    st = ObReferenceObjectByHandle(hReq, EVENT_ALL_ACCESS, *ExEventObjectType, KernelMode,
                                   (PVOID*)&gReqEvent, NULL);
    if (!NT_SUCCESS(st))
    {
        ZwClose(gRspEventHandle);
        ZwClose(gReqEventHandle);
        gRspEventHandle = NULL;
        gReqEventHandle = NULL;
        ZwClose(hSection);
        gSectionHandle = NULL;
        return st;
    }

    st = ObReferenceObjectByHandle(hRsp, EVENT_ALL_ACCESS, *ExEventObjectType, KernelMode,
                                   (PVOID*)&gRspEvent, NULL);
    if (!NT_SUCCESS(st))
    {
        ObDereferenceObject(gReqEvent);
        gReqEvent = NULL;
        ZwClose(gRspEventHandle);
        ZwClose(gReqEventHandle);
        gRspEventHandle = NULL;
        gReqEventHandle = NULL;
        ZwClose(hSection);
        gSectionHandle = NULL;
        return st;
    }

    return STATUS_SUCCESS;
}

// --- dispatch ----------------------------------------------------------------

static NTSTATUS RrShmDispatch(RR_SHM* s)
{
    PUCHAR buf;
    NTSTATUS st = STATUS_INVALID_DEVICE_REQUEST;

    if (s == NULL)
        return STATUS_INVALID_PARAMETER;

    buf = (PUCHAR)s + RR_SHM_HEADER_SIZE;

    s->OutLen = 0;

    // Buffer is 0x100000 bytes; nothing may address past it, whatever the op.
    // The client always gets a defined Status, including for a malformed header.
    if (s->InLen > RR_SHM_BUFFER_SIZE)
    {
        s->Status = STATUS_INVALID_PARAMETER;
        return STATUS_INVALID_PARAMETER;
    }

    switch (s->Op)
    {
    case RR_OP_READ:
        if (s->InLen == 0 || s->InLen > RR_MAX_READ)
        {
            st = STATUS_INVALID_PARAMETER;
            break;
        }
        st = RrRead(s->Pid, s->Address, s->InLen, buf, RR_MAX_READ);
        if (NT_SUCCESS(st))
            s->OutLen = s->InLen;
        break;

    case RR_OP_MODULE:
    {
        RR_MOD_RESP resp;

        if (s->InLen == 0 || (s->InLen & (sizeof(WCHAR) - 1)) != 0 ||
            s->InLen > RR_MAX_NAME * sizeof(WCHAR))
        {
            st = STATUS_INVALID_PARAMETER;
            break;
        }
        resp.Base = 0;
        resp.Size = 0;
        st = RrModule(s->Pid, (WCHAR*)buf, (USHORT)(s->InLen / sizeof(WCHAR)), &resp);
        if (NT_SUCCESS(st))
        {
            RtlCopyMemory(buf, &resp, sizeof(resp));
            s->OutLen = sizeof(resp);
        }
        break;
    }

    case RR_OP_PING:
        *(ULONG*)buf = 0x00010001u;
        s->OutLen = sizeof(ULONG);
        st = STATUS_SUCCESS;
        break;

    case RR_OP_REGION:
        st = RrRegions(s->Pid, s->Address, (RR_REGION_RESP*)buf);
        if (NT_SUCCESS(st))
            s->OutLen = sizeof(RR_REGION_RESP);
        break;

    case RR_OP_STEALTH:
        RtlCopyMemory(buf, &gStealth, sizeof(gStealth));
        s->OutLen = sizeof(gStealth);
        st = STATUS_SUCCESS;
        break;

    case RR_OP_ORPHAN:
        st = RrOrphan(0);
        break;

    default:
        st = STATUS_INVALID_DEVICE_REQUEST;
        break;
    }

    s->Status = st;
    return st;
}

// --- server thread -----------------------------------------------------------

static VOID RrThreadRoutine(PVOID context)
{
    LARGE_INTEGER due;
    UNREFERENCED_PARAMETER(context);

    // Random start delay (150-900 ms) so the first tick never lands at a fixed
    // offset after DriverEntry, then a jittered 8-14 ms tick on every wait.
    due.QuadPart = -10000LL * (LONGLONG)RrRandRange(150, 900);
    KeDelayExecutionThread(KernelMode, FALSE, &due);

    for (;;)
    {
        LONG seq;

        due.QuadPart = -10000LL * (LONGLONG)RrRandRange(8, 14);
        KeWaitForSingleObject(gReqEvent, Executive, KernelMode, FALSE, &due);

        seq = gShm->RequestSeq;
        if (seq == gShm->ResponseSeq)
            continue;                   // stale signal, nothing new to do

        RrShmDispatch(gShm);

        // Publish Status/OutLen before the sequence number that releases the
        // client, then wake it.
        KeMemoryBarrier();
        InterlockedExchange(&gShm->ResponseSeq, seq);
        KeSetEvent(gRspEvent, IO_NO_INCREMENT, FALSE);
    }

    PsTerminateSystemThread(STATUS_SUCCESS);    // not reached
}

// --- entry point -------------------------------------------------------------

#ifdef __cplusplus
extern "C"
#endif
NTSTATUS DriverEntry(PDRIVER_OBJECT drv, PUNICODE_STRING regPath)
{
    HANDLE hThread = NULL;
    NTSTATUS st;

    // Both parameters are ignored on purpose. A mapper hands over a private object
    // that must not be touched, and a service load hands over a real one that this
    // driver has no use for: the transport is objects in \BaseNamedObjects, not a
    // device. Same path either way.
    UNREFERENCED_PARAMETER(drv);
    UNREFERENCED_PARAMETER(regPath);

    RR_DBG("RR: entry seed=%s\n", RR_SEED);

    st = RrCreateObjects();
    if (!NT_SUCCESS(st))
    {
        RR_DBG("RR: create objects failed %08X\n", (ULONG)st);
        return st;
    }

    // Scratch allocation with random padding: churns the pool a little so two
    // loads do not leave an identical pool layout for a scanner to diff.
    {
        PVOID scratch = ExAllocatePoolWithTag(NonPagedPool, 0x100u + RrRandRange(0u, 0x1000u), RR_TAG);
        if (scratch != NULL)
        {
            RtlZeroMemory(scratch, 0x100u);
            ExFreePoolWithTag(scratch, RR_TAG);
        }
    }

    st = PsCreateSystemThread(&hThread, THREAD_ALL_ACCESS, NULL, NULL, NULL,
                              RrThreadRoutine, NULL);
    if (!NT_SUCCESS(st))
        return st;

    ZwClose(hThread);

    // Last step: remove the only reliable signature of a manually mapped driver.
    RrConcealImages();

    return STATUS_SUCCESS;
}