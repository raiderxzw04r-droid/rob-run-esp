import ctypes, ctypes.wintypes as wt, struct
k32 = ctypes.WinDLL("kernel32", use_last_error=True)
ntdll = ctypes.WinDLL("ntdll")
psapi = ctypes.WinDLL("psapi")
k32.OpenProcess.restype = wt.HANDLE
k32.OpenProcess.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
k32.ReadProcessMemory.restype = wt.BOOL
k32.ReadProcessMemory.argtypes = [wt.HANDLE, ctypes.c_void_p, ctypes.c_void_p,
                                  ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
ntdll.NtReadVirtualMemory.argtypes = [wt.HANDLE, ctypes.c_void_p, ctypes.c_void_p,
                                      ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
psapi.EnumDeviceDrivers.argtypes = [ctypes.c_void_p, wt.DWORD, ctypes.POINTER(wt.DWORD)]
arr = (ctypes.c_void_p * 512)(); need = wt.DWORD(0)
psapi.EnumDeviceDrivers(ctypes.byref(arr), ctypes.sizeof(arr), ctypes.byref(need))
base = arr[0]
def rpm(h, a, n):
    b = ctypes.create_string_buffer(n); g = ctypes.c_size_t(0)
    ok = k32.ReadProcessMemory(h, ctypes.c_void_p(a), b, n, ctypes.byref(g))
    return ok, b.raw[:g.value], ctypes.get_last_error()
def ntrpm(h, a, n):
    b = ctypes.create_string_buffer(n); g = ctypes.c_size_t(0)
    st = ntdll.NtReadVirtualMemory(h, ctypes.c_void_p(a), b, n, ctypes.byref(g))
    return st, b.raw[:g.value]
selfh = k32.OpenProcess(0x0410, False, k32.GetCurrentProcessId())
sysh = k32.OpenProcess(0x0410, False, 4)
print("base", hex(base))
print("self rpm :", rpm(selfh, base, 2))
print("self ntrpm:", ntrpm(selfh, base, 2))
print("pid4 rpm :", rpm(sysh, base, 2))
print("pid4 ntrpm:", ntrpm(sysh, base, 2))
import robrun_drv as d
h2 = d.k32.CreateFileW(d.DEVICE, 0xC0000000, 3, None, 3, 0, None)
r = d.RRMem.__new__(d.RRMem); r.h = h2
for sz in (4, 8, 16, 24):
    try:
        print("ioctl size", sz, "->", r._io(0x1000, sz).hex())
    except Exception as e:
        print("ioctl size", sz, "->", e)
