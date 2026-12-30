// rrmem.c - read-only cross-process memory reader. Device + IOCTL. Map with KDU.
#include <ntifs.h>
#include <ntddk.h>

#define RR_DEV   L"\\Device\\rrmem"
#define RR_LINK  L"\\DosDevices\\rrmem"
#define RR_MAX   0x1000
#define RR_NAME  56

#define RR_IOCTL_PING   CTL_CODE(FILE_DEVICE_UNKNOWN, 0x900, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define RR_IOCTL_PEB    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x901, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define RR_IOCTL_MODULE CTL_CODE(FILE_DEVICE_UNKNOWN, 0x902, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define RR_IOCTL_READ   CTL_CODE(FILE_DEVICE_UNKNOWN, 0x903, METHOD_BUFFERED, FILE_ANY_ACCESS)

typedef struct _RR_REQ { ULONG Pid; ULONG Size; ULONG64 Address; } RR_REQ;

typedef struct _RR_UNICODE_STRING { USHORT Length; USHORT MaximumLength; PWCHAR Buffer; } RR_UNICODE_STRING;

typedef struct _RR_LDR_ENTRY
{
    LIST_ENTRY        InLoadOrderLinks;
    LIST_ENTRY        InMemoryOrderLinks;
    LIST_ENTRY        InInitOrderLinks;
    ULONG64           DllBase;
    ULONG64           EntryPoint;
    ULONG             SizeOfImage;
    ULONG             Reserved;
    RR_UNICODE_STRING FullDllName;
    RR_UNICODE_STRING BaseDllName;
} RR_LDR_ENTRY;

#ifdef __cplusplus
extern "C" {
#endif

NTSYSAPI PVOID    NTAPI PsGetProcessPeb(_In_ PEPROCESS Process);
NTSYSAPI NTSTATUS NTAPI MmCopyVirtualMemory(_In_ PEPROCESS SourceProcess, _In_ PVOID SourceAddress,
                                            _In_ PEPROCESS TargetProcess, _Out_ PVOID TargetAddress,
                                            _In_ SIZE_T BufferSize, _In_ KPROCESSOR_MODE PreviousMode,
                                            _Out_ PSIZE_T ReturnSize);

#ifdef __cplusplus
}
#endif

static NTSTATUS RrCopy(PEPROCESS src, ULONG64 addr, PVOID dst, ULONG size)
{
    SIZE_T done = 0;
    NTSTATUS st;

    if (src == NULL || dst == NULL || addr == 0 || size == 0)
        return STATUS_INVALID_PARAMETER;
    if (addr >= (ULONG64)(ULONG_PTR)MmUserProbeAddress)
        return STATUS_INVALID_ADDRESS;
    if (addr + size > (ULONG64)(ULONG_PTR)MmUserProbeAddress)
        return STATUS_INVALID_ADDRESS;

    st = MmCopyVirtualMemory(src, (PVOID)(ULONG_PTR)addr, PsGetCurrentProcess(),
                             dst, size, KernelMode, &done);
    if (!NT_SUCCESS(st))
        return st;
    return (done == size) ? STATUS_SUCCESS : STATUS_PARTIAL_COPY;
}

static WCHAR RrUpper(WCHAR c)
{
    if (c >= L'a' && c <= L'z') return (WCHAR)(c - L'a' + L'A');
    return c;
}

static NTSTATUS RrRead(PIRP Irp, PIO_STACK_LOCATION sp)
{
    RR_REQ req;
    PEPROCESS proc = NULL;
    NTSTATUS st;
    PUCHAR out = (PUCHAR)Irp->AssociatedIrp.SystemBuffer;

    if (out == NULL)
        return STATUS_BUFFER_TOO_SMALL;
    if (sp->Parameters.DeviceIoControl.InputBufferLength < sizeof(RR_REQ))
        return STATUS_BUFFER_TOO_SMALL;

    RtlCopyMemory(&req, out, sizeof(req));

    if (req.Pid == 0 || req.Size == 0 || req.Size > RR_MAX)
        return STATUS_INVALID_PARAMETER;
    if (sp->Parameters.DeviceIoControl.OutputBufferLength < req.Size)
        return STATUS_BUFFER_TOO_SMALL;

    st = PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)req.Pid, &proc);
    if (!NT_SUCCESS(st))
        return st;

    st = RrCopy(proc, req.Address, out, req.Size);
    ObDereferenceObject(proc);

    if (!NT_SUCCESS(st))
        return st;

    Irp->IoStatus.Information = req.Size;
    return STATUS_SUCCESS;
}

static NTSTATUS RrPeb(PIRP Irp, PIO_STACK_LOCATION sp)
{
    RR_REQ req;
    PEPROCESS proc = NULL;
    NTSTATUS st;
    ULONG64 peb;
    PUCHAR out = (PUCHAR)Irp->AssociatedIrp.SystemBuffer;

    if (out == NULL)
        return STATUS_BUFFER_TOO_SMALL;
    if (sp->Parameters.DeviceIoControl.InputBufferLength < sizeof(ULONG))
        return STATUS_BUFFER_TOO_SMALL;
    if (sp->Parameters.DeviceIoControl.OutputBufferLength < sizeof(ULONG64))
        return STATUS_BUFFER_TOO_SMALL;

    RtlZeroMemory(&req, sizeof(req));
    RtlCopyMemory(&req, out, sizeof(ULONG));

    if (req.Pid == 0)
        return STATUS_INVALID_PARAMETER;

    st = PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)req.Pid, &proc);
    if (!NT_SUCCESS(st))
        return st;

    peb = (ULONG64)(ULONG_PTR)PsGetProcessPeb(proc);
    ObDereferenceObject(proc);

    if (peb == 0)
        return STATUS_NOT_FOUND;

    RtlCopyMemory(out, &peb, sizeof(peb));
    Irp->IoStatus.Information = sizeof(peb);
    return STATUS_SUCCESS;
}

static NTSTATUS RrModule(PIRP Irp, PIO_STACK_LOCATION sp)
{
    RR_REQ req;
    PEPROCESS proc = NULL;
    NTSTATUS st = STATUS_NOT_FOUND;
    ULONG64 peb = 0, ldr = 0, node = 0, head = 0;
    ULONG guard;
    PUCHAR out = (PUCHAR)Irp->AssociatedIrp.SystemBuffer;
    WCHAR want[RR_NAME];

    if (out == NULL)
        return STATUS_BUFFER_TOO_SMALL;
    if (sp->Parameters.DeviceIoControl.InputBufferLength < sizeof(RR_REQ))
        return STATUS_BUFFER_TOO_SMALL;
    if (sp->Parameters.DeviceIoControl.OutputBufferLength < 16)
        return STATUS_BUFFER_TOO_SMALL;

    RtlCopyMemory(&req, out, sizeof(req));

    if (req.Pid == 0)
        return STATUS_INVALID_PARAMETER;
    if (req.Size == 0 || req.Size > RR_NAME * sizeof(WCHAR) || (req.Size & 1) != 0)
        return STATUS_INVALID_PARAMETER;
    if (sp->Parameters.DeviceIoControl.InputBufferLength < sizeof(RR_REQ) + req.Size)
        return STATUS_BUFFER_TOO_SMALL;

    RtlZeroMemory(want, sizeof(want));
    RtlCopyMemory(want, out + sizeof(req), req.Size);

    st = PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)req.Pid, &proc);
    if (!NT_SUCCESS(st))
        return st;

    peb = (ULONG64)(ULONG_PTR)PsGetProcessPeb(proc);
    if (peb == 0) { st = STATUS_NOT_FOUND; goto done; }

    st = RrCopy(proc, peb + 0x18, &ldr, sizeof(ldr));
    if (!NT_SUCCESS(st) || ldr == 0) { st = STATUS_NOT_FOUND; goto done; }

    st = RrCopy(proc, ldr + 0x20, &node, sizeof(node));
    if (!NT_SUCCESS(st) || node == 0) { st = STATUS_NOT_FOUND; goto done; }
    head = node;

    for (guard = 0; guard < 512; guard++)
    {
        RR_LDR_ENTRY entry;
        WCHAR entryName[RR_NAME];
        USHORT chars, i;
        BOOLEAN match = TRUE;

        st = RrCopy(proc, node - 0x10, &entry, sizeof(entry));
        if (!NT_SUCCESS(st)) { st = STATUS_NOT_FOUND; goto done; }

        chars = (USHORT)(entry.BaseDllName.Length / sizeof(WCHAR));
        if (chars > 0 && chars <= RR_NAME && entry.DllBase != 0 &&
            chars == (req.Size / sizeof(WCHAR)))
        {
            st = RrCopy(proc, (ULONG64)(ULONG_PTR)entry.BaseDllName.Buffer,
                        entryName, entry.BaseDllName.Length);
            if (NT_SUCCESS(st))
            {
                for (i = 0; i < chars; i++)
                    if (RrUpper(entryName[i]) != RrUpper(want[i])) { match = FALSE; break; }
                if (match)
                {
                    ULONG64 resp[2];
                    resp[0] = entry.DllBase;
                    resp[1] = entry.SizeOfImage;
                    RtlCopyMemory(out, resp, sizeof(resp));
                    Irp->IoStatus.Information = sizeof(resp);
                    st = STATUS_SUCCESS;
                    goto done;
                }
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

static NTSTATUS RrDispatch(PDEVICE_OBJECT Dev, PIRP Irp)
{
    PIO_STACK_LOCATION sp = IoGetCurrentIrpStackLocation(Irp);
    NTSTATUS st = STATUS_INVALID_DEVICE_REQUEST;

    UNREFERENCED_PARAMETER(Dev);

    switch (sp->MajorFunction)
    {
    case IRP_MJ_CREATE:
    case IRP_MJ_CLOSE:
        st = STATUS_SUCCESS;
        break;

    case IRP_MJ_DEVICE_CONTROL:
        switch (sp->Parameters.DeviceIoControl.IoControlCode)
        {
        case RR_IOCTL_PING:
        {
            ULONG cookie = 0x00010001;
            if (Irp->AssociatedIrp.SystemBuffer != NULL &&
                sp->Parameters.DeviceIoControl.OutputBufferLength >= sizeof(ULONG))
            {
                RtlCopyMemory(Irp->AssociatedIrp.SystemBuffer, &cookie, sizeof(cookie));
                Irp->IoStatus.Information = sizeof(cookie);
                st = STATUS_SUCCESS;
            }
            else st = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        case RR_IOCTL_PEB:    st = RrPeb(Irp, sp); break;
        case RR_IOCTL_MODULE: st = RrModule(Irp, sp); break;
        case RR_IOCTL_READ:   st = RrRead(Irp, sp); break;
        }
        break;
    }

    if (st != STATUS_SUCCESS)
        Irp->IoStatus.Information = 0;

    Irp->IoStatus.Status = st;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return st;
}
static VOID RrUnload(PDRIVER_OBJECT drv)
{
    UNICODE_STRING dev, link;

    RtlInitUnicodeString(&dev, RR_DEV);
    RtlInitUnicodeString(&link, RR_LINK);
    IoDeleteSymbolicLink(&link);
    IoDeleteDevice(drv->DeviceObject);
}
NTSTATUS DriverEntry(PDRIVER_OBJECT drv, PUNICODE_STRING reg)
{
    UNICODE_STRING dev, link;
    PDEVICE_OBJECT obj = NULL;
    NTSTATUS st;
    int i;

    UNREFERENCED_PARAMETER(reg);

    RtlInitUnicodeString(&dev, RR_DEV);
    st = IoCreateDevice(drv, 0, &dev, FILE_DEVICE_UNKNOWN, 0, FALSE, &obj);
    if (!NT_SUCCESS(st))
        return st;
    if (obj == NULL)
        return STATUS_UNSUCCESSFUL;

    RtlInitUnicodeString(&link, RR_LINK);
    st = IoCreateSymbolicLink(&link, &dev);
    if (!NT_SUCCESS(st))
    {
        IoDeleteDevice(obj);
        return st;
    }

    for (i = 0; i <= IRP_MJ_MAXIMUM_FUNCTION; i++)
        drv->MajorFunction[i] = RrDispatch;

    obj->Flags &= ~DO_DEVICE_INITIALIZING; 
drv->DriverUnload = RrUnload;
    return STATUS_SUCCESS;
}