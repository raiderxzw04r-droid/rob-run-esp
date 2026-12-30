import ctypes, ctypes.wintypes as wt
b = open("RTCore64.sys", "rb").read()
print("file size", len(b))
print("ioctl 80002048 at", b.find(b"\x48\x20\x00\x80"))
print("ioctl 8000204c at", b.find(b"\x4c\x20\x00\x80"))
print("name RTCore64 at", b.find(b"RTCore64"))
print("device string at", b.find(b"Device\\"))
k32 = ctypes.WinDLL("kernel32", use_last_error=True)
k32.CreateFileW.restype = wt.HANDLE
h = k32.CreateFileW(r"\\.\RTCore64", 0xC0000000, 3, None, 3, 0, None)
print("dev handle", h, "err", ctypes.get_last_error())
buf = (ctypes.c_ubyte * 0x40)()
out = wt.DWORD(0)
for code in (0x80002000, 0x80002004, 0x80002008, 0x8000200C, 0x80002010,
             0x80002014, 0x80002018, 0x80002040, 0x80002044, 0x80002048,
             0x8000204C, 0x80002050):
    ok = k32.DeviceIoControl(h, code, buf, 0x30, buf, 0x30, ctypes.byref(out), None)
    print(hex(code), "ok", ok, "err", ctypes.get_last_error())
