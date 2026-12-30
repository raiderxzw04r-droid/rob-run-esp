import ctypes, ctypes.wintypes as wt
k = ctypes.WinDLL("kernel32", use_last_error=True)
k.OpenFileMappingW.restype = wt.HANDLE
k.OpenFileMappingW.argtypes = [wt.DWORD, wt.BOOL, wt.LPCWSTR]
h = k.OpenFileMappingW(0xF001F, False, "245c19b4")
print("DEVICE_OK" if h and h != wt.HANDLE(-1).value else "DEVICE_NO")