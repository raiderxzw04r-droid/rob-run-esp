import ctypes, ctypes.wintypes as wt, subprocess, time
k = ctypes.WinDLL("kernel32", use_last_error=True)
n = ctypes.WinDLL("ntdll")
k.OpenProcess.restype = wt.HANDLE
p = subprocess.Popen(["notepad.exe"]); time.sleep(1.5)
h = k.OpenProcess(0x410, False, p.pid)
print("handle:", h, "err:", ctypes.get_last_error())
class PBI(ctypes.Structure):
    _fields_ = [("a", ctypes.c_void_p), ("peb", ctypes.c_void_p), ("b", ctypes.c_size_t),
                ("c", ctypes.c_long), ("d", ctypes.c_size_t), ("e", ctypes.c_size_t)]
pbi = PBI(); r = wt.DWORD(0)
n.NtQueryInformationProcess(h, 0, ctypes.byref(pbi), ctypes.sizeof(pbi), ctypes.byref(r))
print("peb:", hex(pbi.peb or 0))
buf = ctypes.create_string_buffer(8); got = ctypes.c_size_t(0)
ok = k.ReadProcessMemory(h, ctypes.c_void_p((pbi.peb or 0) + 0x10), buf, 8, ctypes.byref(got))
print("read ok:", ok, "err:", ctypes.get_last_error(), "got:", got.value)
p.kill()
