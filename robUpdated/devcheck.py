import ctypes
import ctypes.wintypes as wt

k = ctypes.WinDLL("kernel32", use_last_error=True)
k.CreateFileW.restype = wt.HANDLE
h = k.CreateFileW("\\\\.\\rrmem", 0xC0000000, 0, None, 3, 0, None)
print("DEVICE_OK" if h and h != wt.HANDLE(-1).value else "DEVICE_NO")