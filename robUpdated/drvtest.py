# drvtest.py - proves whether driver reads reach ANOTHER process
import ctypes, ctypes.wintypes as wt, struct, subprocess, time, traceback

k32 = ctypes.WinDLL("kernel32", use_last_error=True)
ntdll = ctypes.WinDLL("ntdll")
k32.OpenProcess.restype = wt.HANDLE
k32.OpenFileMappingW.restype = wt.HANDLE

def main():
    if not ctypes.windll.shell32.IsUserAnAdmin():
        print("WARNING: not elevated.\n")

    probe = k32.OpenFileMappingW(0xF001F, False, "245c19b4")
    if probe in (0, -1, None):
        print("Driver is NOT mapped.")
        print("Run load_driver.bat first, then run this again.")
        return

    import robrun_drv
    d = robrun_drv.get()
    print("driver open, ping ok")

    p = subprocess.Popen(["notepad.exe"])
    time.sleep(1.5)
    h = k32.OpenProcess(0x1010, False, p.pid)

    class PBI(ctypes.Structure):
        _fields_ = [("a", ctypes.c_void_p), ("peb", ctypes.c_void_p), ("b", ctypes.c_size_t),
                    ("c", ctypes.c_long), ("d", ctypes.c_size_t), ("e", ctypes.c_size_t)]

    pbi = PBI(); ret = ctypes.c_ulong(0)
    ntdll.NtQueryInformationProcess(h, 0, ctypes.byref(pbi), ctypes.sizeof(pbi), ctypes.byref(ret))
    peb = pbi.peb or 0
    print("notepad peb = 0x%X" % peb)
    if not peb:
        print("RESULT: FAILED - could not get the PEB")
        p.kill(); return

    d.set_pid(p.pid)
    base = struct.unpack("<Q", d.read(peb + 0x10, 8))[0]
    print("notepad image base = 0x%X" % base)
    got = d.read(base, 2)
    print("first bytes via driver = %r" % got)
    print("RESULT:", "CROSS-PROCESS OK" if got == b"MZ" else "STALE / WRONG")
    p.kill()

if __name__ == "__main__":
    try:
        main()
    except Exception:
        print("\n--- error ---")
        traceback.print_exc()
        print("\nIf it says the section is not open, the driver is not mapped.")
    finally:
        try:
            input("\nPress ENTER to close...")
        except Exception:
            pass