# robrun_drv.py - read-only kernel memory access for the ROB RUN ESP via RTCore64.sys
import ctypes, ctypes.wintypes as wt, json, os, struct

HERE = os.path.dirname(os.path.abspath(__file__))
CAL = os.path.join(HERE, "robrun_rtcore.json")
DEV = "\\\\.\\RTCore64"

k32 = ctypes.WinDLL("kernel32", use_last_error=True)
psapi = ctypes.WinDLL("psapi", use_last_error=True)

k32.CreateFileW.restype = wt.HANDLE
k32.CreateFileW.argtypes = [wt.LPCWSTR, wt.DWORD, wt.DWORD, ctypes.c_void_p, wt.DWORD, wt.DWORD, wt.HANDLE]
k32.DeviceIoControl.restype = wt.BOOL
k32.DeviceIoControl.argtypes = [wt.HANDLE, wt.DWORD, ctypes.c_void_p, wt.DWORD,
                                ctypes.c_void_p, wt.DWORD, ctypes.POINTER(wt.DWORD), ctypes.c_void_p]
k32.CloseHandle.argtypes = [wt.HANDLE]
k32.VirtualAlloc.restype = ctypes.c_void_p
k32.VirtualAlloc.argtypes = [ctypes.c_void_p, ctypes.c_size_t, wt.DWORD, wt.DWORD]
k32.VirtualFree.argtypes = [ctypes.c_void_p, ctypes.c_size_t, wt.DWORD]
k32.GetModuleHandleW.restype = ctypes.c_void_p
psapi.EnumDeviceDrivers.argtypes = [ctypes.c_void_p, wt.DWORD, ctypes.POINTER(wt.DWORD)]
psapi.GetDeviceDriverBaseNameW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p, wt.DWORD]

class RTCoreError(OSError):
    pass

class RTCore:
    BULKS = (8, 4)
    A_LAYOUTS = [(8, 0x10, 0x30), (0, 8, 0x30), (8, 0x18, 0x30), (0, 0x10, 0x30),
                 (0, 8, 0x18), (8, 0x10, 0x18), (0, 8, 0x28), (0, 0x10, 0x28)]
    B_LAYOUTS = [(0, 8, 0x10, 0x30), (8, 0x10, 0x18, 0x30), (0x10, 0, 8, 0x30),
                 (0, 0x10, 0x18, 0x30), (8, 0x18, 0x10, 0x30)]

    def __init__(self):
        self.h = k32.CreateFileW(DEV, 0xC0000000, 0, None, 3, 0, None)
        if not self.h or self.h == wt.HANDLE(-1).value:
            raise RTCoreError("cannot open %s (err %d)" % (DEV, ctypes.get_last_error()))
        self._pat = b"MZ" + bytes((i * 7 + 3) & 0xFF for i in range(0x1000 - 2))
        if os.path.exists(CAL):
            try:
                self._apply(json.load(open(CAL)))
                if self._selftest():
                    print("rtcore: cached layout ioctl=0x%08X bulk=%d" % (self.ioctl, self.bulk))
                    return
            except Exception:
                pass
        self._calibrate()
        json.dump({"ioctl": self.ioctl, "aoff": self.aoff, "soff": self.soff,
                   "insz": self.insz, "outsz": self.outsz, "voff": self.voff,
                   "doff": self.doff, "bulk": self.bulk}, open(CAL, "w"))

    def _apply(self, c):
        (self.ioctl, self.aoff, self.soff, self.insz,
         self.outsz, self.voff, self.bulk) = (c["ioctl"], c["aoff"], c["soff"],
                                              c["insz"], c.get("outsz", 0x100),
                                              c.get("voff", -1), c.get("bulk", 4))
        self.doff = c.get("doff", -1)

    def _raw(self, addr, size):
        need = max(self.insz, self.aoff + 8, self.soff + 8,
                   (self.doff + 8) if self.doff >= 0 else 0)
        ib = ctypes.create_string_buffer(need)
        struct.pack_into("<Q", ib, self.aoff, addr)
        struct.pack_into("<I", ib, self.soff, size)
        dst = None
        if self.doff >= 0:
            dst = ctypes.create_string_buffer(max(size, 8))
            struct.pack_into("<Q", ib, self.doff, ctypes.addressof(dst))
        ob = ctypes.create_string_buffer(self.outsz)
        got = wt.DWORD(0)
        if not k32.DeviceIoControl(self.h, self.ioctl, ib, need, ob,
                                   self.outsz, ctypes.byref(got), None):
            return None
        if dst is not None:
            return dst.raw[:size]
        if self.voff < 0:
            return None
        return ob.raw[self.voff:self.voff + size]

    def read(self, addr, n):
        if n <= 0:
            return b""
        out = bytearray(n); done = 0; step = self.bulk
        while done < n:
            pos = addr + done
            base = pos & ~(step - 1)
            off = pos - base
            want = min(step, off + (n - done), 0x1000 - (base & 0xFFF))
            buf = self._raw(base, want)
            if not buf or len(buf) < want:
                raise RTCoreError("read failed at 0x%X" % pos)
            piece = buf[off:off + (n - done)]
            out[done:done + len(piece)] = piece
            done += len(piece)
        return bytes(out)

    def read_safe(self, addr, n):
        out = bytearray(); done = 0
        while done < n:
            pos = addr + done
            want = min(n - done, 0x1000 - (pos & 0xFFF))
            try:
                b = self.read(pos, want)
            except Exception:
                break
            if not b:
                break
            out += b
            done += len(b)
            if len(b) < want:
                break
        return bytes(out)

    def _selftest(self):
        try:
            return self.read(k32.GetModuleHandleW(None), 2) == b"MZ"
        except Exception:
            return False

    def _calibrate(self):
        scratch = k32.VirtualAlloc(ctypes.c_void_p(0x20000000), 0x1000, 0x3000, 0x04) \
                  or k32.VirtualAlloc(None, 0x1000, 0x3000, 0x04)
        dest = k32.VirtualAlloc(None, 0x1000, 0x3000, 0x04)
        if not scratch or not dest:
            raise RTCoreError("VirtualAlloc failed")
        ctypes.memmove(scratch, self._pat, 0x1000)
        print("rtcore: calibrating (scratch 0x%X)" % scratch)

        ioctls = []
        for a, b in ((0, 0x1000), (0x80002000, 0x80002100), (0x8000A000, 0x8000A100),
                     (0x220000, 0x220400), (0x22E000, 0x22E400)):
            ioctls += list(range(a, b, 4))

        def call(ioctl, aoff, soff, insz, doff):
            need = max(insz, aoff + 8, soff + 8, (doff + 8) if doff is not None else 0)
            ib = ctypes.create_string_buffer(need)
            struct.pack_into("<Q", ib, aoff, scratch)
            struct.pack_into("<I", ib, soff, 8)
            if doff is not None:
                ctypes.memset(dest, 0, 0x40)
                struct.pack_into("<Q", ib, doff, dest)
            ob = ctypes.create_string_buffer(0x100)
            got = wt.DWORD(0)
            if not k32.DeviceIoControl(self.h, ioctl, ib, need, ob, 0x100,
                                       ctypes.byref(got), None):
                return None
            return ctypes.string_at(dest, 8) if doff is not None else ob.raw

        try:
            for ioctl in ioctls:
                for aoff, soff, insz in self.A_LAYOUTS:
                    out = call(ioctl, aoff, soff, insz, None)
                    if not out:
                        continue
                    pos = out.find(b"MZ")
                    if pos >= 0 and out[pos:pos + 8] == self._pat[:8]:
                        self._apply({"ioctl": ioctl, "aoff": aoff, "soff": soff,
                                     "insz": insz, "outsz": 0x100, "voff": pos,
                                     "doff": -1, "bulk": 4})
                        for s in self.BULKS:
                            if self._raw(scratch + 0x400, s) == self._pat[0x400:0x400 + s]:
                                self.bulk = s
                                break
                        print("rtcore: calibrated ioctl=0x%08X addr@%d voff=0x%X"
                              % (ioctl, aoff, pos))
                        return
            for ioctl in ioctls:
                for aoff, doff, soff, insz in self.B_LAYOUTS:
                    out = call(ioctl, aoff, soff, insz, doff)
                    if not out or out[:2] != b"MZ":
                        continue
                    self._apply({"ioctl": ioctl, "aoff": aoff, "soff": soff,
                                 "insz": insz, "outsz": 0x100, "voff": -1,
                                 "doff": doff, "bulk": 4})
                    for s in self.BULKS:
                        if self._raw(scratch + 0x400, s) == self._pat[0x400:0x400 + s]:
                            self.bulk = s
                            break
                    print("rtcore: calibrated ioctl=0x%08X addr@%d dest@%d"
                          % (ioctl, aoff, doff))
                    return
            raise RTCoreError("no working RTCore64 read layout")
        finally:
            k32.VirtualFree(dest, 0, 0x8000)

def _nt_base():
    arr = (ctypes.c_void_p * 1024)(); need = wt.DWORD(0)
    if not psapi.EnumDeviceDrivers(arr, ctypes.sizeof(arr), ctypes.byref(need)):
        return 0
    for d in list(arr)[:need.value // ctypes.sizeof(ctypes.c_void_p)]:
        nm = ctypes.create_unicode_buffer(260)
        psapi.GetDeviceDriverBaseNameW(d, nm, 260)
        if nm.value.lower() in ("ntoskrnl.exe", "ntkrnlmp.exe"):
            return d or 0
    return 0

_DRV = None

def get():
    global _DRV
    if _DRV is None:
        _DRV = RTCore()
    return _DRV

def read(addr, n):
    return get().read(addr, n)

def read_safe(addr, n):
    return get().read_safe(addr, n)

def _export(nt, name):
    d = get()
    try:
        e = struct.unpack("<I", d.read(nt + 0x3C, 4))[0]
        opt = nt + e + 0x18
        if struct.unpack("<H", d.read(opt, 2))[0] != 0x20B:
            return 0
        exp = nt + struct.unpack("<I", d.read(opt + 0x70, 4))[0]
        n_names = struct.unpack("<I", d.read(exp + 0x18, 4))[0]
        names = nt + struct.unpack("<I", d.read(exp + 0x20, 4))[0]
        funcs = nt + struct.unpack("<I", d.read(exp + 0x1C, 4))[0]
        ords = nt + struct.unpack("<I", d.read(exp + 0x24, 4))[0]
        for i in range(min(n_names, 6000)):
            rva = struct.unpack("<I", d.read(names + i * 4, 4))[0]
            s = d.read(nt + rva, 48).split(b"\0")[0].decode("ascii", "ignore")
            if s == name:
                o = struct.unpack("<H", d.read(ords + i * 2, 2))[0]
                return nt + struct.unpack("<I", d.read(funcs + o * 4, 4))[0]
    except Exception:
        pass
    return 0

def peb_for_name(image):
    d = get()
    nt = _nt_base()
    if not nt:
        raise RTCoreError("ntoskrnl not located")
    p = _export(nt, "PsInitialSystemProcess")
    if not p:
        raise RTCoreError("PsInitialSystemProcess not found")
    sys_ep = struct.unpack("<Q", d.read(p, 8))[0]
    links = 0
    for o in range(0x300, 0x900, 8):
        try:
            f = struct.unpack("<Q", d.read(sys_ep + o, 8))[0]
            if not (0xFFFF800000000000 <= f < 0xFFFFFFFFFFFFFF00) or f & 7:
                continue
            if struct.unpack("<Q", d.read(f + 8, 8))[0] == sys_ep + o:
                links = o
                break
        except Exception:
            continue
    if not links:
        raise RTCoreError("ActiveProcessLinks not resolved")
    want = image.lower().encode()
    node = sys_ep
    for _ in range(4000):
        buf = d.read_safe(node, 0x900)
        if want in buf.lower():
            for o in range(0x300, 0x900, 8):
                try:
                    q = struct.unpack("<Q", d.read(node + o, 8))[0]
                    if not (0x10000 <= q < 0x800000000000) or q & 7:
                        continue
                    ib = struct.unpack("<Q", d.read(q + 0x10, 8))[0]
                    if d.read(ib, 2) == b"MZ":
                        return q
                except Exception:
                    continue
            break
        node = struct.unpack("<Q", buf[links:links + 8])[0] - links
        if node == sys_ep:
            break
    raise RTCoreError("PEB not resolved")