import ctypes
k = ctypes.windll.kernel32
k.CreateFileW.restype = ctypes.c_void_p
h = k.CreateFileW("\\\\.\\RTCore64", 0xC0000000, 0, None, 3, 0, None)
print("DEVICE_OK" if h not in (0, -1, None) else "DEVICE_NO")