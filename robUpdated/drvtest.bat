import ctypes, ctypes.wintypes as wt, subprocess, time, traceback

k32 = ctypes.WinDLL("kernel32", use_last_error=True)
k32.OpenProcess.restype = wt.HANDLE
k32.CreateFileW.restype = wt.HANDLE


def main():
    h = k32.CreateFileW("\\\\.\\rrmem", 0xC0000000, 0, None, 3, 0, None)
    if not h or h == wt.HANDLE(-1).value:
        print("Driver is NOT loaded. Run load_driver.bat first.")
        return

    import robrun_drv
    d = robrun_drv.get()
    print("driver open, ping ok")

    p = subprocess.Popen(["notepad.exe"])
    time.sleep(1.5)

    peb = d.peb(p.pid)
    print("notepad pid %d peb = 0x%X" % (p.pid, peb))
    if not peb:
        print("RESULT: FAILED - no PEB")
        p.kill()
        return

    base = d.read(peb + 0x10, 8)
    ib = int.from_bytes(base, "little")
    print("notepad image base = 0x%X" % ib)
    got = d.read(ib, 2)
    print("first bytes via driver = %r" % got)
    print("RESULT:", "CROSS-PROCESS OK" if got == b"MZ" else "WRONG")
    p.kill()


if __name__ == "__main__":
    try:
        main()
    except Exception:
        print("\n--- error ---")
        traceback.print_exc()
    finally:
        try:
            input("\nPress ENTER to close...")
        except Exception:
            pass