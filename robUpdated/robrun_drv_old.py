# robrun_drv.py - read-only access via the rrmem section transport (seed e35f4071)
import ctypes, ctypes.wintypes as wt, struct

SECTION = "245c19b4"
REQ_EVT = "c0cff55c"
RSP_EVT = "414b0ef4"
MAGIC   = 0x0b380e6c
VERSION = 1

OP_READ, OP_MODULE, OP_PING = 0x1190, 0x1191, 0x1192

HDR, BUF = 0x40, 0x100000
TOTAL    = HDR + BUF
MAX_READ = 0x100000

FILE_MAP_ALL = 0xF001F
EVENT_ALL    = 0x1F0003

k32 = ctypes.WinDLL("kernel32", use_last_error=True)
ntdll = ctypes.WinDLL("ntdll")
k32.OpenFileMappingW.restype = wt.HANDLE
k32.OpenFileMappingW.argtypes = [wt.DWORD, wt.BOOL, wt.LPCWSTR]
k32.MapViewOfFile.restype = ctypes.c_void_p
k32.MapViewOfFile.argtypes = [wt.HANDLE, wt.DWORD, wt.DWORD, wt.DWORD, ctypes.c_size_t]
k32.OpenEventW.restype = wt.HANDLE
k32.OpenEventW.argtypes = [wt.DWORD, wt.BOOL, wt.LPCWSTR]
k32.SetEvent.argtypes = [wt.HANDLE]
k32.WaitForSingleObject.argtypes = [wt.HANDLE, wt.DWORD]
k32.CloseHandle.argtypes = [wt.HANDLE]
k32.OpenProcess.restype = wt.HANDLE
k32.OpenProcess.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
k32.CreateToolhelp32Snapshot.restype = wt.HANDLE
k32.CreateToolhelp32Snapshot.argtypes = [wt.DWORD, wt.DWORD]
k32.Process32FirstW.argtypes = [wt.HANDLE, ctypes.c_void_p]
k32.Process32NextW.argtypes = [wt.HANDLE, ctypes.c_void_p]
ntdll.NtQueryInformationProcess.argtypes = [wt.HANDLE, wt.DWORD, ctypes.c_void_p,
                                            wt.DWORD, ctypes.POINTER(wt.DWORD)]

INVALID = wt.HANDLE(-1).value


class RTCoreError(OSError):
    pass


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
    pe = PE()
    pe.dwSize = ctypes.sizeof(PE)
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
    pbi = PBI()
    ret = wt.DWORD(0)
    ntdll.NtQueryInformationProcess(h, 0, ctypes.byref(pbi), ctypes.sizeof(pbi), ctypes.byref(ret))
    k32.CloseHandle(h)
    return pbi.peb or 0


class RRMem:
    bulk = 0x1000

    def __init__(self):
        self.h = k32.OpenFileMappingW(FILE_MAP_ALL, False, SECTION)
        if not self.h or self.h == INVALID:
            raise RTCoreError("section %s not open (err %d) - driver not mapped"
                              % (SECTION, ctypes.get_last_error()))
        self.view = k32.MapViewOfFile(self.h, FILE_MAP_ALL, 0, 0, TOTAL)
        if not self.view:
            k32.CloseHandle(self.h)
            raise RTCoreError("MapViewOfFile failed (err %d)" % ctypes.get_last_error())
        self.buf = (ctypes.c_char * TOTAL).from_address(self.view)
        self.req = k32.OpenEventW(EVENT_ALL, False, REQ_EVT)
        self.rsp = k32.OpenEventW(EVENT_ALL, False, RSP_EVT)
        if not self.req or not self.rsp:
            raise RTCoreError("events not open (err %d)" % ctypes.get_last_error())
        self.pid = 0
        self.seq = struct.unpack_from("<i", self.buf, 0x04)[0]
        if struct.unpack_from("<I", self.buf, 0x00)[0] != MAGIC:
            raise RTCoreError("bad magic - driver and client seeds differ")
        if struct.unpack_from("<I", self.buf, 0x34)[0] != VERSION:
            raise RTCoreError("protocol version mismatch")
        if self._call(OP_PING, 0, 0) != 0:
            raise RTCoreError("ping failed")
        if struct.unpack_from("<I", self.buf, HDR)[0] != 0x00010001:
            raise RTCoreError("ping cookie wrong")

    def set_pid(self, pid):
        self.pid = int(pid or 0)

    def _call(self, op, addr, inlen, timeout=8000):
        self.seq += 1
        struct.pack_into("<I", self.buf, 0x0C, op)
        struct.pack_into("<I", self.buf, 0x10, self.pid)
        struct.pack_into("<I", self.buf, 0x14, inlen)
        struct.pack_into("<I", self.buf, 0x18, 0)
        struct.pack_into("<i", self.buf, 0x1C, 0)
        struct.pack_into("<Q", self.buf, 0x20, addr)
        struct.pack_into("<i", self.buf, 0x04, self.seq)
        k32.SetEvent(self.req)
        if k32.WaitForSingleObject(self.rsp, timeout) != 0:
            return -1073741824
        if struct.unpack_from("<i", self.buf, 0x08)[0] != self.seq:
            return -1073741824
        return struct.unpack_from("<i", self.buf, 0x1C)[0]

    def _raw(self, addr, size):
        if self._call(OP_READ, addr, size) != 0:
            return None
        n = struct.unpack_from("<I", self.buf, 0x18)[0]
        return bytes(self.buf[HDR:HDR + n])

    def read(self, addr, n):
        if n <= 0:
            return b""
        out = bytearray()
        done = 0
        while done < n:
            pos = addr + done
            want = min(n - done, 0x1000 - (pos & 0xFFF), MAX_READ)
            b = self._raw(pos, want)
            if not b:
                raise RTCoreError("read failed at 0x%X" % pos)
            out += b
            done += len(b)
        return bytes(out)

    def read_safe(self, addr, n):
        out = bytearray()
        done = 0
        while done < n:
            pos = addr + done
            want = min(n - done, 0x1000 - (pos & 0xFFF), MAX_READ)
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

    def module(self, pid, name):
        nb = name.encode("utf-16-le")
        if len(nb) > 112:
            return 0, 0
        old, self.pid = self.pid, pid
        try:
            ctypes.memmove(self.view + HDR, nb, len(nb))
            if self._call(OP_MODULE, 0, len(nb)) != 0:
                return 0, 0
            return struct.unpack_from("<QQ", self.buf, HDR)
        finally:
            self.pid = old

    def _find_pid(self):
        every = [(p, n) for p, n in enum_pids() if p not in (0, 4)]
        for pid, _ in every:
            if self.module(pid, "GameAssembly.dll")[0] and _peb(pid):
                self.pid = pid
                return pid
        raise RTCoreError("ROB RUN is not running")

    def _pid(self):
        return self.pid or self._find_pid()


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
            p = _peb(pid)
            if p:
                d.set_pid(pid)
                return p
    raise RTCoreError("PEB not resolved for %s" % image)