// rrprobe - the smallest possible manual-map payload.
//
// Purpose: isolate what EAC reacts to. This driver creates no driver object, no
// device, no symbolic link, no thread and no callback - DriverEntry returns and
// that is the whole driver. The only artifact left behind is the image itself:
// an executable nonpaged-pool allocation that is not backed by any loaded module.
//
//   * if a match still ends with Reason = 403, the image in the pool is the
//     trigger and no transport design can help - the code has to live inside a
//     legitimately loaded, signed module instead;
//   * if the match is clean, the unbacked image is invisible to the anti-cheat
//     and the trigger is the DRIVER_OBJECT that rrmem creates with
//     IoCreateDriver, which is exactly what the section transport removes.
//
// It does nothing else on purpose. No imports beyond ntoskrnl, no CRT.

#include <ntifs.h>
#include <ntddk.h>

extern "C" NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath)
{
    UNREFERENCED_PARAMETER(DriverObject);
    UNREFERENCED_PARAMETER(RegistryPath);
    return STATUS_SUCCESS;
}