// rrthread - isolates the last unknown artifact of the section transport.
//
// The section transport (rrmem + SHM-PROTOCOL.md) leaves four things behind:
// one named section, two named events, the unbacked image, and one system
// thread whose start address lives in that unbacked image. rrprobe already
// proved that the image itself is not what EAC reacts to. This payload tests
// the other half: nothing at all except a resident kernel thread.
//
//   * kick with rrthread mapped -> EAC looks at kernel threads and compares
//     their start addresses against loaded modules; a thread is not usable and
//     the transport has to be request-driven instead (hijacked dispatch of a
//     legitimately loaded driver, no persistent thread);
//   * clean with rrthread mapped -> a pool-backed thread start address is
//     invisible to this build, and the section + thread design is safe to ship.
//
// The thread creates no objects: it just waits one second at a time, so the
// only artifacts are the image and the ETHREAD.

#include <ntifs.h>
#include <ntddk.h>

static VOID RrThreadRoutine(PVOID context)
{
    LARGE_INTEGER delay;

    UNREFERENCED_PARAMETER(context);

    delay.QuadPart = -10000000LL;   // 1 second, relative
    for (;;)
        KeDelayExecutionThread(KernelMode, FALSE, &delay);
}

extern "C" NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath)
{
    HANDLE thread = NULL;
    NTSTATUS st;

    // Same code path for a manual map and for a real load.
    UNREFERENCED_PARAMETER(DriverObject);
    UNREFERENCED_PARAMETER(RegistryPath);

    st = PsCreateSystemThread(&thread, THREAD_ALL_ACCESS, NULL, NULL, NULL,
                              RrThreadRoutine, NULL);
    if (!NT_SUCCESS(st))
        return st;

    ZwClose(thread);
    return STATUS_SUCCESS;
}