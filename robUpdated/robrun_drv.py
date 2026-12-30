# robrun_drv.py - read-only kernel memory access for the ROB RUN ESP via rrmem.sys
import ctypes, ctypes.wintypes as wt, re, struct

DEV = "\\\\.\\rrmem"

IOCTL_PING   = 0x222000
IOCTL_PEB    = 0x222004
IOCTL_MODULE = 0x222008
IOCTL_READ   = 0x22200C

PING_COOKIE = 0x00010001
MAX_READ = 0x10000
NAME_MAX = 56

PREF = re.compile(r"(rob|unity|shipping|game)", re.I)

k32 = ctypes.WinDLL("kernel32", use_last_error=True)
k32.CreateFileW.restype = wt.HANDLE
k32.CreateFileW.argtypes = [wt.LPCWSTR, wt.DWORD, wt.DWORD, ctypes.c_void_p,
                            wt.DWORD, wt.DWORD, wt.HANDLE]
k32.DeviceIoControl.restype = wt.BOOL
k32.DeviceIoControl.argtypes = [wt.HANDLE, wt.DWORD, ctypes.c_void_p, wt.DWORD,
                                ctypes.c_void_p, wt.DWORD, ctypes.POINTER(wt.DWORD),
                                ctypes.c_void_p]
k32.CloseHandle.argtypes = [wt.HANDLE]
k32.CreateToolhelp32Snapshot.restype = wt.HANDLE
k32.CreateToolhelp32Snapshot.argtypes = [wt.DWORD, wt.DWORD]
k32.Process32FirstW.argtypes = [wt.HANDLE, ctypes.c_void_p]
k32.Process32NextW.argtypes = [wt.HANDLE, ctypes.c_void_p]

INVALID = wt.HANDLE(-1).value


class RTCoreError(OSError):
    pass


class PE(ctypes.Structure):
    _fields_ = [("dwSize", wt.DWORD), ("cntUsage", wt.DWORD), ("th32ProcessID", wt.DWORD),
                ("th32DefaultHeapID", ctypes.c_void_p), ("th32ModuleID", wt.DWORD),
                ("cntThreads", wt.DWORD), ("th32ParentProcessID", wt.DWORD),
                ("pcPriClassBase", ctypes.c_long), ("dwFlags", wt.DWORD),
                ("szExeFile", ctypes.c_wchar * 260)]


def enum_pids():
    out = []
    snap = k32.CreateToolhelp32Snapshot(0x2, 0)
    if not snap or snap == INVALID:
        return out
    pe = PE()
    pe.dwSize = ctypes.sizeof(PE)
    if k32.Process32FirstW(snap, ctypes.byref(pe)):
        while True:
            out.append((pe.th32ProcessID, pe.szExeFile))
            if not k32.Process32NextW(snap, ctypes.byref(pe)):
                break
    k32.CloseHandle(snap)
    return out


class RRMem:
    ioctl = IOCTL_PING
    bulk = 0x1000

    def __init__(self):
        self.h = k32.CreateFileW(DEV, 0xC0000000, 0, None, 3, 0, None)
        if not self.h or self.h == INVALID:
            raise RTCoreError("cannot open %s (err %d) - run load_driver.bat"
                              % (DEV, ctypes.get_last_error()))
        self.pid = 0
        if not self.ping():
            k32.CloseHandle(self.h)
            raise RTCoreError("driver did not answer the ping")

    def _call(self, code, ib, insz, ob, outsz):
        got = wt.DWORD(0)
        ok = k32.DeviceIoControl(self.h, code, ib, insz, ob, outsz,
                                 ctypes.byref(got), None)
        return (got.value, ob.raw) if ok else (0, None)

    def ping(self):
        ob = ctypes.create_string_buffer(4)
        n, raw = self._call(IOCTL_PING, None, 0, ob, 4)
        return n == 4 and struct.unpack("<I", raw[:4])[0] == PING_COOKIE

    def _find_pid(self):
        named = [pid for pid, name in enum_pids()
                 if pid not in (0, 4) and PREF.search(name or "")]
        for pid in named:
            if self.peb(pid):
                self.pid = pid
                return pid
        raise RTCoreError("ROB RUN is not running")

    def _pid(self):
        return self.pid or self._find_pid()

    def peb(self, pid):
        ib = ctypes.create_string_buffer(4)
        struct.pack_into("<I", ib, 0, pid)
        ob = ctypes.create_string_buffer(8)
        n, raw = self._call(IOCTL_PEB, ib, 4, ob, 8)
        return struct.unpack("<Q", raw[:8])[0] if n == 8 else 0

    def module(self, pid, name):
        if not name or len(name) > NAME_MAX:
            return 0, 0
        nb = name.encode("utf-16-le")
        ib = ctypes.create_string_buffer(16 + len(nb))
        struct.pack_into("<IIQ", ib, 0, pid, len(nb), 0)
        ctypes.memmove(ctypes.addressof(ib) + 16, nb, len(nb))
        ob = ctypes.create_string_buffer(16)
        n, raw = self._call(IOCTL_MODULE, ib, 16 + len(nb), ob, 16)
        if n != 16:
            return 0, 0
        base, size = struct.unpack("<QQ", raw[:16])
        return (base, size) if base else (0, 0)

    def _raw(self, addr, size):
        ib = ctypes.create_string_buffer(16)
        struct.pack_into("<IIQ", ib, 0, self._pid(), size, addr)
        ob = ctypes.create_string_buffer(size)
        n, raw = self._call(IOCTL_READ, ib, 16, ob, size)
        return raw[:n] if n else None

    def read(self, addr, n):
        if n <= 0:
            return b""
        out = bytearray(n)
        done = 0
        while done < n:
            pos = addr + done
            want = min(n - done, 0x1000 - (pos & 0xFFF))
            buf = self._raw(pos, want)
            if not buf:
                raise RTCoreError("read failed at 0x%X" % pos)
            out[done:done + len(buf)] = buf
            done += len(buf)
        return bytes(out)

    def read_safe(self, addr, n):
        out = bytearray()
        done = 0
        while done < n:
            pos = addr + done
            want = min(n - done, 0x1000 - (pos & 0xFFF))
            try:
                b = self._raw(pos, want)
            except Exception:
                break
            if not b:
                break
            out += b
            done += len(b)
            if len(b) < want:
                break
        return bytes(out)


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
    d = get()
    for pid, name in enum_pids():
        if (name or "").lower() == image.lower():
            p = d.peb(pid)
            if p:
                return p
    raise RTCoreError("PEB not resolved for %s" % image)