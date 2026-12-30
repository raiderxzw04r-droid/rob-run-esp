# robrun_drv.py - read-only kernel reads via RTCore64 (sc-loaded, no mapping).
import ctypes, ctypes.wintypes as wt, struct

DEVICE, IOCTL_RD, BUF, DATA, CR3_OFF = r"\\.\RTCore64", 0x80002048, 0x30, 0x18, 0x28

k32 = ctypes.WinDLL("kernel32", use_last_error=True)
ntdll = ctypes.WinDLL("ntdll")
psapi = ctypes.WinDLL("psapi")

k32.CreateFileW.restype = wt.HANDLE
k32.CreateFileW.argtypes = [wt.LPCWSTR, wt.DWORD, wt.DWORD, ctypes.c_void_p,
                            wt.DWORD, wt.DWORD, wt.HANDLE]
k32.DeviceIoControl.restype = wt.BOOL
k32.DeviceIoControl.argtypes = [wt.HANDLE, wt.DWORD, ctypes.c_void_p, wt.DWORD,
                                ctypes.c_void_p, wt.DWORD, ctypes.POINTER(wt.DWORD),
                                ctypes.c_void_p]
k32.OpenProcess.restype = wt.HANDLE
k32.OpenProcess.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
k32.CloseHandle.argtypes = [wt.HANDLE]
k32.ReadProcessMemory.restype = wt.BOOL
k32.ReadProcessMemory.argtypes = [wt.HANDLE, ctypes.c_void_p, ctypes.c_void_p,
                                  ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
k32.GetProcAddress.restype = ctypes.c_void_p
k32.GetProcAddress.argtypes = [wt.HANDLE, ctypes.c_char_p]
k32.CreateToolhelp32Snapshot.restype = wt.HANDLE
k32.CreateToolhelp32Snapshot.argtypes = [wt.DWORD, wt.DWORD]
k32.Process32FirstW.argtypes = [wt.HANDLE, ctypes.c_void_p]
k32.Process32NextW.argtypes = [wt.HANDLE, ctypes.c_void_p]
psapi.EnumDeviceDrivers.argtypes = [ctypes.c_void_p, wt.DWORD, ctypes.POINTER(wt.DWORD)]
ntdll.NtQueryInformationProcess.argtypes = [wt.HANDLE, wt.DWORD, ctypes.c_void_p,
                                            wt.DWORD, ctypes.POINTER(wt.DWORD)]

INVALID = wt.HANDLE(-1).value


class RTCoreError(OSError):
    pass


class RT64(ctypes.Structure):
    _pack_ = 1
    _fields_ = [("Pad0", ctypes.c_ubyte * 8), ("Address", ctypes.c_uint64),
                ("Pad1", ctypes.c_ubyte * 8), ("ReadSize", ctypes.c_uint32),
                ("Value", ctypes.c_uint32), ("Pad3", ctypes.c_ubyte * 16)]


class PE(ctypes.Structure):
    _fields_ = [("dwSize", wt.DWORD), ("cntUsage", wt.DWORD), ("th32ProcessID", wt.DWORD),
                ("th32DefaultHeapID", ctypes.c_void_p), ("th32ModuleID", wt.DWORD),
                ("cntThreads", wt.DWORD), ("th32ParentProcessID", wt.DWORD),
                ("pcPriClassBase", ctypes.c_long), ("dwFlags", wt.DWORD),
                ("szExeFile", ctypes.c_wchar * 260)]


class PBI(ctypes.Structure):
    _fields_ = [("a", ctypes.c_void_p), ("peb", ctypes.c_void_p), ("b", ctypes.c_size_t),
                ("c", ctypes.c_long), ("d", ctypes.c_size_t), ("e", ctypes.c_size_t)]


def enum_pids():
    out = []
    snap = k32.CreateToolhelp32Snapshot(0x2, 0)
    if not snap or snap == INVALID:
        return out
    pe = PE(); pe.dwSize = ctypes.sizeof(PE)
    if k32.Process32FirstW(snap, ctypes.byref(pe)):
        while True:
            out.append((pe.th32ProcessID, pe.szExeFile))
            if not k32.Process32NextW(snap, ctypes.byref(pe)):
                break
    k32.CloseHandle(snap)
    return out


def _peb(pid):
    h = k32.OpenProcess(0x1010, False, pid)
    if not h:
        return 0
    pbi = PBI(); ret = wt.DWORD(0)
    ntdll.NtQueryInformationProcess(h, 0, ctypes.byref(pbi), ctypes.sizeof(pbi), ctypes.byref(ret))
    k32.CloseHandle(h)
    return pbi.peb or 0


class RRMem:
    bulk = 0x1000

    def __init__(self):
        self.h = k32.CreateFileW(DEVICE, 0xC0000000, 3, None, 3, 0, None)
        if not self.h or self.h == INVALID:
            raise RTCoreError("RTCore64 not loaded (err %d) - run load_rtcore.bat"
                              % ctypes.get_last_error())
        self.pid = self.cr3 = 0
        self.step = 4
        self._tl = {}
        self._self = k32.OpenProcess(0x0410, False, k32.GetCurrentProcessId())
        self._kbase = 0
        self._apl = self._img = self._pidoff = 0
        self._calib()

    def _io(self, pa, size):
        req = RT64()
        req.Address = pa
        req.ReadSize = size
        out = wt.DWORD(0)
        if not k32.DeviceIoControl(self.h, IOCTL_RD, ctypes.byref(req), BUF,
                                   ctypes.byref(req), BUF, ctypes.byref(out), None):
            raise RTCoreError("ioctl failed at 0x%X (err %d)" % (pa, ctypes.get_last_error()))
        return ctypes.string_at(ctypes.byref(req, DATA), size)

    def _phys(self, pa, n, step=None):
        st = step or self.step
        out = bytearray(); d = 0
        while d < n:
            c = min(n - d, st, 0x1000 - ((pa + d) & 0xFFF))
            out += self._io(pa + d, c)
            d += c
        return bytes(out)

    def _q(self, pa):
        return struct.unpack("<Q", self._phys(pa, 8))[0]

    def _tbl(self, pa, idx):
        key = (pa, idx)
        v = self._tl.get(key)
        if v is None:
            v = self._q(pa + idx * 8)
            if len(self._tl) < 500000:
                self._tl[key] = v
        return v

    def _va2pa(self, va):
        cr3 = self._cr3()
        e = self._tbl(cr3, (va >> 39) & 0x1FF)
        if not e & 1:
            raise RTCoreError("unmapped 0x%X" % va)
        e = self._tbl(e & 0x000FFFFFFFFFF000, (va >> 30) & 0x1FF)
        if not e & 1:
            raise RTCoreError("unmapped 0x%X" % va)
        if e & 0x80:
            return (e & 0x000FFFFFC0000000) + (va & 0x3FFFFFFF)
        e = self._tbl(e & 0x000FFFFFFFFFF000, (va >> 21) & 0x1FF)
        if not e & 1:
            raise RTCoreError("unmapped 0x%X" % va)
        if e & 0x80:
            return (e & 0x000FFFFFFFE00000) + (va & 0x1FFFFF)
        e = self._tbl(e & 0x000FFFFFFFFFF000, (va >> 12) & 0x1FF)
        if not e & 1:
            raise RTCoreError("unmapped 0x%X" % va)
        return (e & 0x000FFFFFFFFFF000) + (va & 0xFFF)

    def _rpm(self, va, n):
        buf = ctypes.create_string_buffer(n)
        got = ctypes.c_size_t(0)
        if not k32.ReadProcessMemory(self._self, ctypes.c_void_p(va), buf, n, ctypes.byref(got)):
            return b""
        return buf.raw[:got.value]

    def _rpm_q(self, va):
        b = self._rpm(va, 8)
        return struct.unpack("<Q", b)[0] if len(b) == 8 else 0

    def _ntos(self):
        if self._kbase:
            return self._kbase
        arr = (ctypes.c_void_p * 512)()
        need = wt.DWORD(0)
        if not psapi.EnumDeviceDrivers(ctypes.byref(arr), ctypes.sizeof(arr), ctypes.byref(need)):
            raise RTCoreError("EnumDeviceDrivers failed")
        if not arr[0] or self._rpm(arr[0], 2) != b"MZ":
            raise RTCoreError("ntoskrnl base not resolved")
        self._kbase = arr[0]
        return self._kbase

    def _rva(self, name):
        va = k32.GetProcAddress(ctypes.c_void_p(self._kbase), name)
        if not va:
            raise RTCoreError("export %s missing" % name.decode())
        return va - self._kbase

    def _verify(self, head):
        cur, names = self._rpm_q(head), []
        for _ in range(6):
            if not cur or cur == head:
                break
            b = self._rpm(cur - self._apl + self._img, 16)
            if not b:
                return False
            nm = b.split(b"\0")[0]
            if not nm or not all(32 <= c < 127 for c in nm):
                return False
            names.append(nm)
            cur = self._rpm_q(cur)
        return len(names) >= 3

    def _calib(self):
        head = self._ntos() + self._rva(b"PsActiveProcessHead")
        fl = self._rpm_q(head)
        if not fl:
            raise RTCoreError("process list empty")
        for off in range(0x100, 0xA00, 8):
            ep = fl - off
            if ep & 0xF:
                continue
            buf = self._rpm(ep, 0xA00)
            if len(buf) < 0xA00:
                continue
            i = buf.find(b"System")
            if i < 0 or i > 0x900:
                continue
            pidoff = -1
            for j in range(0, i, 4):
                if i - j <= 0x120 and struct.unpack_from("<I", buf, j)[0] == 4:
                    pidoff = j
                    break
            if pidoff < 0:
                continue
            self._apl, self._img, self._pidoff = off, i, pidoff
            if self._verify(head):
                return
        raise RTCoreError("EPROCESS layout not found")

    def _find_cr3(self, pid):
        head = self._kbase + self._rva(b"PsActiveProcessHead")
        cur = self._rpm_q(head)
        for _ in range(2048):
            if not cur or cur == head:
                break
            ep = cur - self._apl
            if self._rpm(ep + self._pidoff, 4) == struct.pack("<I", pid):
                return self._rpm_q(ep + CR3_OFF) & 0x000FFFFFFFFFF000
            cur = self._rpm_q(cur)
        raise RTCoreError("process %d not found" % pid)

    def _selftest(self):
        try:
            pa = self._va2pa(self._kbase)
        except Exception:
            return
        ref = b"".join(self._io(pa + d, 4) for d in range(0, 24, 4))
        for cand in (24, 16, 8):
            try:
                if self._phys(pa, 24, cand) == ref:
                    self.step = cand
                    return
            except Exception:
                continue

    def _cr3(self):
        if not self.cr3:
            if not self.pid:
                raise RTCoreError("no pid set")
            self.cr3 = self._find_cr3(self.pid)
            if self.step == 4:
                self._selftest()
        return self.cr3

    def set_pid(self, pid):
        pid = int(pid or 0)
        if pid != self.pid:
            self.pid, self.cr3 = pid, 0
            self._tl.clear()

    def read(self, addr, n):
        if n <= 0:
            return b""
        out = bytearray(); d = 0
        while d < n:
            va = addr + d
            pa = self._va2pa(va)
            c = min(n - d, self.step, 0x1000 - (va & 0xFFF))
            out += self._phys(pa, c)
            d += c
        return bytes(out)

    def read_safe(self, addr, n):
        out = bytearray(); d = 0
        while d < n:
            va = addr + d
            try:
                pa = self._va2pa(va)
                c = min(n - d, self.step, 0x1000 - (va & 0xFFF))
                out += self._phys(pa, c)
            except Exception:
                break
            d += c
        return bytes(out)

    def _q_va(self, va):
        return struct.unpack("<Q", self.read(va, 8))[0]

    def module(self, pid, name):
        old = self.pid
        try:
            self.set_pid(pid)
            peb = _peb(pid)
            if not peb:
                return 0, 0
            head = self._q_va(peb + 0x18) + 0x20
            cur = self._q_va(head)
            for _ in range(800):
                if not cur or cur == head:
                    break
                base = self._q_va(cur + 0x20)
                size = self._q_va(cur + 0x30)
                ln = self._q_va(cur + 0x48) & 0xFFFF
                bp = self._q_va(cur + 0x50)
                if base and 0 < ln < 0x200 and bp:
                    if self.read_safe(bp, ln).decode("utf-16-le", "ignore").lower() == name.lower():
                        return base, size
                cur = self._q_va(cur)
        except Exception:
            pass
        finally:
            self.set_pid(old)
        return 0, 0

    def peb_for_name(self, image):
        for pid, name in enum_pids():
            if (name or "").lower() == image.lower():
                p = _peb(pid)
                if p:
                    self.set_pid(pid)
                    return p
        raise RTCoreError("PEB not resolved for %s" % image)


_DRV = None


def get():
    global _DRV
    if _DRV is None:
        _DRV = RRMem()
    return _DRV


def read(addr, n):
    return get().read(addr, n)


def read_safe(addr, n):
    return get().read_safe(addr, n)


def peb_for_name(image):
    return get().peb_for_name(image)
