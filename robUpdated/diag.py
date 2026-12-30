import ctypes, ctypes.wintypes as wt, struct
k32 = ctypes.WinDLL("kernel32", use_last_error=True)
psapi = ctypes.WinDLL("psapi")
k32.OpenProcess.restype = wt.HANDLE
k32.OpenProcess.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
k32.ReadProcessMemory.restype = wt.BOOL
k32.ReadProcessMemory.argtypes = [wt.HANDLE, ctypes.c_void_p, ctypes.c_void_p,
                                  ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
psapi.EnumDeviceDrivers.argtypes = [ctypes.c_void_p, wt.DWORD, ctypes.POINTER(wt.DWORD)]
arr = (ctypes.c_void_p * 512)()
need = wt.DWORD(0)
ok = psapi.EnumDeviceDrivers(ctypes.byref(arr), ctypes.sizeof(arr), ctypes.byref(need))
print("enum:", ok, "err:", ctypes.get_last_error(), "count:", need.value // 8)
print("first entry:", hex(arr[0] or 0))
h = k32.OpenProcess(0x0410, False, k32.GetCurrentProcessId())
print("self handle:", h, "err:", ctypes.get_last_error())
hits = 0
for base in arr:
    if not base:
        continue
    buf = ctypes.create_string_buffer(2)
    got = ctypes.c_size_t(0)
    if k32.ReadProcessMemory(h, ctypes.c_void_p(base), buf, 2, ctypes.byref(got)) and buf.raw[:2] == b"MZ":
        hits += 1
print("MZ hits via rpm:", hits)
import robrun_drv as d
h2 = d.k32.CreateFileW(d.DEVICE, 0xC0000000, 3, None, 3, 0, None)
print("device handle:", h2, "err:", ctypes.get_last_error())
r = d.RRMem.__new__(d.RRMem)
r.h = h2
print("phys 0x1000:", r._io(0x1000, 16).hex())
