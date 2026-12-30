// rrkill - one-shot diagnostic mapped by the manual mapper (KDU via tools\kdu-map.ps1).
//
// It removes the rrmem device and its symlink, then returns. The point is to
// tell apart two detection surfaces without rebooting:
//   * if EAC keeps kicking with no device object left, it is finding the
//     manually mapped image itself;
//   * if the kicks stop, only the device/link was visible to it.
//
// Nothing is created here, so this image leaves no device behind either.

#include <ntifs.h>
#include <ntddk.h>

NTSTATUS DriverEntry(PDRIVER_OBJECT drv, PUNICODE_STRING regPath)
{
    UNREFERENCED_PARAMETER(drv);
    UNREFERENCED_PARAMETER(regPath);

    UNICODE_STRING devName, symName;
    PDEVICE_OBJECT dev = NULL;
    PFILE_OBJECT file = NULL;

    RtlInitUnicodeString(&devName, L"\\Device\\IpHlpSvc");
    RtlInitUnicodeString(&symName, L"\\DosDevices\\IpHlpSvc");

    NTSTATUS st = IoGetDeviceObjectPointer(&devName, FILE_READ_DATA, &file, &dev);
    if (!NT_SUCCESS(st))
        return st;

    IoDeleteSymbolicLink(&symName);
    IoDeleteDevice(dev);

    // The reference taken by IoGetDeviceObjectPointer is the last one, so the
    // device object is actually freed here.
    ObDereferenceObject(file);
    return STATUS_SUCCESS;
}