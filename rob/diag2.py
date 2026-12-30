# diag2.py (narrow) - finds the read ioctl/layout, minimal risk, saves the config
import ctypes, ctypes.wintypes as wt, struct, os, json, traceback

k32 = ctypes.WinDLL("kernel32", use_last_error=True)
k32.DeviceIoControl.restype = wt.BOOL
k32.DeviceIoControl.argtypes = [wt.HANDLE, wt.DWORD, ctypes.c_void_p, wt.DWORD,
                                ctypes.c_void_p, wt.DWORD, ctypes.POINTER(wt.DWORD), ctypes.c_void_p]
k32.CreateFileW.restype = ctypes.c_void_p
k32.VirtualAlloc.restype = ctypes.c_void_p
k32.VirtualAlloc.argtypes = [ctypes.c_void_p, ctypes.c_size_t, wt.DWORD, wt.DWORD]

HERE = os.path.dirname(os.path.abspath(__file__))
CAL = os.path.join(HERE, "robrun_rtcore.json")
LOG = []
PAT = b"MZ" + bytes((i * 7 + 3) & 0xFF for i in range(0xFFE))

def p(s=""):
    print(s)
    LOG.append(str(s))

def main():
    p("=== RTCore64 layout scan (narrow) ===")
    h = k32.CreateFileW("\\\\.\\RTCore64", 0xC0000000, 0, None, 3, 0, None)
    if h in (0, -1, None):
        p("!! cannot open the device (err %d)" % ctypes.get_last_error())
        p("   run load_driver.bat first")
        return
    p("device opened")

    src = k32.VirtualAlloc(ctypes.c_void_p(0x20000000), 0x1000, 0x3000, 0x04) \
          or k32.VirtualAlloc(None, 0x1000, 0x3000, 0x04)
    dst = k32.VirtualAlloc(None, 0x1000, 0x3000, 0x04)
    if not src or not dst:
        p("!! VirtualAlloc failed")
        return
    ctypes.memmove(src, PAT, 0x1000)
    p("scratch src=0x%X dst=0x%X" % (src, dst))

    ioctls = []
    for a, b in ((0x80002000, 0x80002080), (0x220000, 0x220080), (0x22E000, 0x22E100)):
        ioctls += list(range(a, b, 4))

    def call(io, aoff, soff, insz, doff=None):
        need = max(insz, aoff + 8, soff + 8, (doff + 8) if doff is not None else 0)
        ib = ctypes.create_string_buffer(need)
        struct.pack_into("<Q", ib, aoff, src)
        struct.pack_into("<I", ib, soff, 8)
        if doff is not None:
            ctypes.memset(dst, 0, 0x40)
            struct.pack_into("<Q", ib, doff, dst)
        ob = ctypes.create_string_buffer(0x100)
        got = wt.DWORD(0)
        ok = k32.DeviceIoControl(h, io, ib, need, ob, 0x100, ctypes.byref(got), None)
        return ok, ob.raw

    hit = None
    p("\nscheme A: value comes back in the output buffer")
    for io in ioctls:
        for aoff, soff, insz in [(8, 0x10, 0x30), (0, 8, 0x30), (8, 0x18, 0x30), (0, 0x10, 0x30)]:
            try:
                ok, out = call(io, aoff, soff, insz)
            except Exception:
                continue
            if not ok:
                continue
            pos = out.find(b"MZ")
            if pos >= 0:
                p("HIT ioctl=0x%08X addr@%d size@%d insz=0x%X voff=0x%X"
                  % (io, aoff, soff, insz, pos))
                hit = {"ioctl": io, "aoff": aoff, "soff": soff, "insz": insz,
                       "outsz": 0x100, "voff": pos, "doff": -1, "bulk": 4}
                break
        if hit:
            break

    if not hit:
        p("no hits in scheme A")
        p("\nscheme B: driver writes into a pointer you supply")
        for io in ioctls:
            for aoff, doff, soff, insz in [(0, 8, 0x10, 0x30), (8, 0x10, 0x18, 0x30),
                                           (0x10, 0, 8, 0x30)]:
                try:
                    ok, out = call(io, aoff, soff, insz, doff)
                except Exception:
                    continue
                if not ok:
                    continue
                if ctypes.string_at(dst, 2) == b"MZ":
                    p("HIT ioctl=0x%08X addr@%d size@%d dest@%d insz=0x%X"
                      % (io, aoff, soff, doff, insz))
                    hit = {"ioctl": io, "aoff": aoff, "soff": soff, "insz": insz,
                           "outsz": 0x100, "voff": -1, "doff": doff, "bulk": 4}
                    break
            if hit:
                break

    if hit:
        json.dump(hit, open(CAL, "w"))
        p("\nsaved to robrun_rtcore.json - run drvtest.bat next")
    else:
        p("\nno hits at all")

if __name__ == "__main__":
    try:
        main()
    except Exception:
        print("\n--- error ---")
        traceback.print_exc()
    finally:
        try:
            open(os.path.join(HERE, "diag2.log"), "w").write("\n".join(LOG))
        except Exception:
            pass
        try:
            input("\nPress ENTER to close...")
        except Exception:
            pass