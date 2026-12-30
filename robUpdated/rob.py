# ROB RUN read-only external ESP v8 (PEB from NtQueryInformationProcess, driver reads)
import ctypes, ctypes.wintypes as wt, struct, sys, subprocess, time, threading, re, os, traceback, math, json

HERE = os.path.dirname(os.path.abspath(__file__))
LOG = open(os.path.join(HERE, "robrun_esp.log"), "w", encoding="utf-8")
GOM_CACHE = os.path.join(HERE, "robrun_gom.json")

def log(*a):
    s = " ".join(str(x) for x in a)
    print(s)
    try:
        LOG.write(s + "\n"); LOG.flush()
    except Exception:
        pass

def fail(msg):
    log("\n!! " + msg)
    log("Log saved to robrun_esp.log - send me the tail of it.")
    try:
        input("\nPress ENTER to close...")
    except Exception:
        pass
    sys.exit(1)

log("python", sys.version.replace("\n", " "))
if sys.maxsize <= 2**32:
    fail("32-bit Python. Install the 64-bit build from python.org.")

k32 = ctypes.WinDLL("kernel32", use_last_error=True)
ntdll = ctypes.WinDLL("ntdll")
u32 = ctypes.windll.user32
u32.SetProcessDPIAware()

k32.OpenProcess.restype = wt.HANDLE
k32.OpenProcess.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
k32.CloseHandle.argtypes = [wt.HANDLE]
k32.ReadProcessMemory.restype = wt.BOOL
k32.ReadProcessMemory.argtypes = [wt.HANDLE, ctypes.c_void_p, ctypes.c_void_p,
                                  ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
k32.VirtualQueryEx.restype = ctypes.c_size_t
k32.VirtualQueryEx.argtypes = [wt.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t]
k32.CreateToolhelp32Snapshot.restype = wt.HANDLE
k32.CreateToolhelp32Snapshot.argtypes = [wt.DWORD, wt.DWORD]
k32.Process32FirstW.argtypes = [wt.HANDLE, ctypes.c_void_p]
k32.Process32NextW.argtypes = [wt.HANDLE, ctypes.c_void_p]
ntdll.NtQueryInformationProcess.argtypes = [wt.HANDLE, ctypes.c_ulong, ctypes.c_void_p,
                                            ctypes.c_ulong, ctypes.POINTER(ctypes.c_ulong)]

def is_admin():
    try:
        return ctypes.windll.shell32.IsUserAnAdmin() != 0
    except Exception:
        return False

if not is_admin():
    log("not elevated - relaunching as administrator ...")
    try:
        ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable,
                                            '"%s"' % os.path.abspath(__file__), HERE, 1)
    except Exception:
        pass
    time.sleep(1)
    sys.exit(0)

import tkinter as tk
log("imports ok, elevated:", is_admin())

try:
    import robrun_drv
    DRV = robrun_drv.get()
    log("driver ok: ioctl=0x%08X bulk=%d" % (DRV.ioctl, DRV.bulk))
except Exception as e:
    DRV = None
    log("driver unavailable (%s)" % e)

GA_NAME = "GameAssembly.dll"

C_NAME, C_NS, C_PARENT, C_FIELDS, C_STATICS = 0x10, 0x18, 0x58, 0x80, 0xC0
F_NAME, F_TYPE, F_OFFSET = 0x00, 0x08, 0x18
TYPE_R4, TYPE_R8, TYPE_I4, TYPE_STRING = 0x0C, 0x0D, 0x08, 0x0E
ATTR_STATIC = 0x0010

HINT = re.compile(r"(player|enemy|unit|entity|character|ped|npc|bot|actor)", re.I)
MANAGER_HINT = re.compile(r"(manager|world|network|net|server|spawn|zone|game|sim|system|controller)", re.I)
HP_RE = re.compile(r"(^|_)(hp|health|currenthealth|currenthp)$", re.I)
MAXHP_RE = re.compile(r"(max|maximum).*(hp|health)", re.I)
TEAM_RE = re.compile(r"(team|faction|side)", re.I)
NAME_RE = re.compile(r"(nick|name|username|displayname)", re.I)
PREF = re.compile(r"(rob|unity|shipping|game)", re.I)
SKIP = {"system", "registry", "memory compression", "svchost.exe", "csrss.exe",
        "wininit.exe", "winlogon.exe", "services.exe", "lsass.exe", "smss.exe",
        "fontdrvhost.exe", "dwm.exe", "explorer.exe", "conhost.exe", "sihost.exe"}

P = None
GA_BASE = GA_SIZE = 0
GOM = 0
CLS_OFF = -1
OBJ_OFF = -1
_fo, _ss, _fl = {}, {}, {}

class MBI(ctypes.Structure):
    _fields_ = [("BaseAddress", ctypes.c_void_p), ("AllocationBase", ctypes.c_void_p),
                ("AllocationProtect", wt.DWORD), ("RegionSize", ctypes.c_size_t),
                ("State", wt.DWORD), ("Protect", wt.DWORD), ("Type", wt.DWORD)]

class PBI(ctypes.Structure):
    _fields_ = [("ExitStatus", ctypes.c_void_p), ("PebBaseAddress", ctypes.c_void_p),
                ("AffinityMask", ctypes.c_size_t), ("BasePriority", ctypes.c_long),
                ("UniqueProcessId", ctypes.c_size_t), ("InheritedFromUniqueProcessId", ctypes.c_size_t)]

class Proc:
    def __init__(self, pid, handle, name, peb=0):
        self.pid, self.h, self.name, self.peb = pid, handle, name, peb
        self.rpm = handle is not None

    def read(self, addr, n):
        if self.rpm:
            try:
                buf = ctypes.create_string_buffer(n)
                got = ctypes.c_size_t(0)
                if k32.ReadProcessMemory(self.h, ctypes.c_void_p(addr), buf, n, ctypes.byref(got)):
                    return buf.raw[:got.value]
            except Exception:
                pass
            self.rpm = False
            log("  rpm blocked, using driver reads")
        if DRV is None:
            raise OSError(ctypes.get_last_error())
        return DRV.read_safe(addr, n)

    def close(self):
        try:
            if self.h:
                k32.CloseHandle(self.h)
        except Exception:
            pass

def open_proc(pid, name):
if DRV is not None:
        DRV.set_pid(pid)
    for rights in (0x0410, 0x1010, 0x1000):
        h = k32.OpenProcess(rights, False, pid)
        if h:
            return Proc(pid, h, name)
    if DRV is not None:
        return Proc(pid, None, name)
    raise OSError(ctypes.get_last_error())

def mbi_at(a):
    if P is None or P.h is None:
        return None
    m = MBI()
    if not k32.VirtualQueryEx(P.h, ctypes.c_void_p(a), ctypes.byref(m), ctypes.sizeof(m)):
        return None
    return m

def valid(a):
    if not a or not (0x10000 <= a < 0x800000000000):
        return False
    if P is not None and P.rpm:
        m = mbi_at(a)
        if m is not None:
            return m.State == 0x1000 and not (m.Protect & 0x101)
    if DRV is None:
        return False
    try:
        DRV.read(a, 4)
        return True
    except Exception:
        return False

def rb(a, n):
    try:
        return P.read(a, n)
    except Exception:
        return None

def rq(a):
    b = rb(a, 8)
    return struct.unpack("<Q", b)[0] if b and len(b) == 8 else 0

def ri(a):
    b = rb(a, 4)
    return struct.unpack("<i", b)[0] if b and len(b) == 4 else 0

def rf(a):
    b = rb(a, 4)
    return struct.unpack("<f", b)[0] if b and len(b) == 4 else 0.0

def rb1(a):
    b = rb(a, 1)
    return b[0] if b else 0

def rstr(a, n=96):
    b = rb(a, n)
    return b.split(b"\0")[0].decode("utf-8", "ignore") if b else ""

def unpack_q(buf):
    if not buf:
        return ()
    n = len(buf) // 8
    return struct.unpack("<%dQ" % n, buf[:n * 8])

class PE(ctypes.Structure):
    _fields_ = [("dwSize", wt.DWORD), ("cntUsage", wt.DWORD), ("th32ProcessID", wt.DWORD),
                ("th32DefaultHeapID", ctypes.c_void_p), ("th32ModuleID", wt.DWORD),
                ("cntThreads", wt.DWORD), ("th32ParentProcessID", wt.DWORD),
                ("pcPriClassBase", ctypes.c_long), ("dwFlags", wt.DWORD),
                ("szExeFile", ctypes.c_wchar * 260)]

def enum_pids():
    out = []
    snap = k32.CreateToolhelp32Snapshot(0x2, 0)
    if not snap or snap == wt.HANDLE(-1).value:
        return out
    pe = PE(); pe.dwSize = ctypes.sizeof(PE)
    if k32.Process32FirstW(snap, ctypes.byref(pe)):
        while True:
            out.append((pe.th32ProcessID, pe.szExeFile, pe.th32ParentProcessID))
            if not k32.Process32NextW(snap, ctypes.byref(pe)):
                break
    k32.CloseHandle(snap)
    return out

def _walk_ldr(proc, peb, want):
    P_backup = globals().get("P")
    globals()["P"] = proc
    try:
        ldr = rq(peb + 0x18)
        if not ldr:
            return 0, 0
        head = ldr + 0x20
        cur = rq(head)
        for _ in range(600):
            if not cur or cur == head:
                break
            base = rq(cur + 0x20)
            size = rq(cur + 0x30)
            ln = rq(cur + 0x48) & 0xFFFF
            bufp = rq(cur + 0x50)
            if base and ln and bufp and ln < 0x200:
                nm = rb(bufp, ln)
                if nm and nm.decode("utf-16-le", "ignore").lower() == want:
                    return base, size
            cur = rq(cur)
    finally:
        globals()["P"] = P_backup
    return 0, 0

def module_base(proc, want="gameassembly.dll"):
    if not proc.peb:
        return 0, 0
    return _walk_ldr(proc, proc.peb, want)

def printable(s):
    return len(s) >= 2 and all(c.isalnum() or c in "_<>`." for c in s)

def looks_like_list(a):
    size = rq(a)
    table = rq(a + 8)
    if not (200 < size < 400000) or not valid(table):
        return False
    for i in range(8):
        e = rq(table + i * 0x10 * 8)
        if not valid(e) or not printable(rstr(e + C_NAME, 40)):
            return False
    return True

def ga_writable_ranges():
    allw, pref = [], []
    try:
        e = struct.unpack("<I", rb(GA_BASE + 0x3C, 4))[0]
        nt = GA_BASE + e
        nsec = struct.unpack("<H", rb(nt + 6, 2))[0]
        optsz = struct.unpack("<H", rb(nt + 0x14, 2))[0]
        sec = nt + 0x18 + optsz
        for i in range(min(nsec, 96)):
            s = sec + i * 40
            name = (rb(s, 8) or b"").split(b"\0")[0].lower()
            vsz, va = struct.unpack("<II", rb(s + 8, 8))
            ch = struct.unpack("<I", rb(s + 0x24, 4))[0]
            if (ch & 0x80000000) and va and vsz:
                r = (GA_BASE + va, min(vsz, 0x400000))
                allw.append(r)
                if b"data" in name or b"bss" in name:
                    pref.append(r)
    except Exception:
        pass
    return pref or allw

def find_gom():
    for base, size in ga_writable_ranges():
        log("  scan 0x%X +0x%X" % (base, size))
        buf = rb(base, size)
        if not buf:
            continue
        n = len(buf) // 8
        vals = struct.unpack("<%dQ" % n, buf[:n * 8])
        for i, v in enumerate(vals):
            if 200 < v < 400000 and looks_like_list(base + i * 8):
                return base + i * 8
    return 0

def resolve_runtime(gom):
    global GOM, CLS_OFF, OBJ_OFF
    GOM = gom
    for o in (0, 8, 0x10):
        if looks_like_list(gom + o):
            CLS_OFF = o
            if looks_like_list(gom + o + 0x10):
                OBJ_OFF = o + 0x10
            break
    return CLS_OFF >= 0

def try_cached_gom():
    try:
        c = json.load(open(GOM_CACHE))
    except Exception:
        return False
    if c.get("ga_size") != GA_SIZE:
        return False
    a = GA_BASE + c["off"]
    if not looks_like_list(a) or not resolve_runtime(a):
        return False
    log("runtime from cache at 0x%X" % a)
    return True

def attach():
    global P, GOM, CLS_OFF, OBJ_OFF, GA_BASE, GA_SIZE
    log("looking for the Unity game process ...")
    t0, note = time.time(), 0.0
    while True:
        procs = enum_pids()
        rob = {pid for pid, n, _ in procs if PREF.search(n or "")}
        kids = [(pid, n) for pid, n, ppid in procs if ppid in rob and pid not in rob]
        named = [(pid, n) for pid, n, _ in procs if PREF.search(n or "") and pid not in {p for p, _ in kids}]
        rest = [(pid, n) for pid, n, _ in procs
                if pid not in {p for p, _ in kids + named} and (n or "").lower() not in SKIP]
        order = kids + named + rest
        log("candidates: children=%d named=%d other=%d" % (len(kids), len(named), len(rest)))

        for pid, name in order:
            if pid in (0, 4):
                continue
            try:
                proc = open_proc(pid, name)
            except Exception:
                continue
            P = proc
            try:
                pbi = PBI(); ret = ctypes.c_ulong(0)
                st = ntdll.NtQueryInformationProcess(proc.h, 0, ctypes.byref(pbi),
                                                     ctypes.sizeof(pbi), ctypes.byref(ret))
                if st == 0:
                    proc.peb = pbi.PebBaseAddress or 0
            except Exception:
                pass
            if not proc.peb and DRV is not None:
                try:
                    proc.peb = robrun_drv.peb_for_name(name)
                except Exception as e:
                    log("  peb lookup failed: %s" % e)
            if not proc.peb:
                proc.close(); continue
            try:
                base, size = module_base(proc)
            except Exception:
                base, size = 0, 0
            if not base:
                proc.close()
                continue
            log("  %s (pid %d) has %s at 0x%X - scanning" % (name, pid, GA_NAME, base))
            GA_BASE, GA_SIZE = base, size or 0x4000000
            if try_cached_gom():
                log("runtime at 0x%X in %s (pid %d)" % (GOM, name, pid))
                return
            gom = find_gom()
            if gom:
                resolve_runtime(gom)
                try:
                    json.dump({"ga_size": GA_SIZE, "off": gom - GA_BASE}, open(GOM_CACHE, "w"))
                except Exception:
                    pass
                log("runtime at 0x%X in %s (pid %d)" % (gom, name, pid))
                return
            log("  no runtime in %s" % name)
            proc.close()

        if time.time() - t0 > 600:
            fail("No process with a Unity runtime found. Send me the log.")
        if time.time() - note > 10:
            log("retrying ...")
            note = time.time()
        time.sleep(3)

def class_list():
    base = GOM + CLS_OFF
    size = rq(base)
    table = rq(base + 8)
    if not (200 < size < 400000) or not valid(table):
        return []
    return list(unpack_q(rb(table, size * 8)))

def _field_ptrs(klass):
    fields = rq(klass + C_FIELDS)
    if not valid(fields):
        return []
    out, off, step = [], 0, 32
    while off < 4096:
        buf = rb(fields + off * 8, step * 8)
        if not buf:
            break
        chunk = unpack_q(buf)
        hit_end = False
        for p in chunk:
            if not p:
                hit_end = True
                break
            out.append(p)
        if hit_end or len(chunk) < step:
            break
        off += len(chunk)
    return out

def field_list(klass):
    if klass in _fl:
        return _fl[klass]
    out = []
    for fi in _field_ptrs(klass):
        out.append((rstr(fi + F_NAME, 96), ri(fi + F_OFFSET), rb1(fi + F_TYPE), rb1(fi + F_TYPE + 4)))
    _fl[klass] = out
    return out

def field_off(klass, name):
    if not klass:
        return -1
    for fname, off, t, a in field_list(klass):
        if fname == name:
            return off
    return -1

def statics(klass):
    if klass not in _ss:
        _ss[klass] = rq(klass + C_STATICS)
    return _ss[klass]

def is_component(klass):
    k, d = klass, 0
    while k and d < 32:
        if rstr(k + C_NAME, 64) in ("Component", "MonoBehaviour", "Behaviour"):
            return True
        k = rq(k + C_PARENT)
        d += 1
    return False

def is_list_obj(a):
    if not valid(a):
        return 0
    items = rq(a + 0x10)
    n = ri(a + 0x18)
    return n if (valid(items) and 0 < n <= 20000) else 0

def discover():
    log("scanning classes ...")
    cands = []
    for k in class_list():
        if not valid(k):
            continue
        if rstr(k + C_NS, 64).startswith(("UnityEngine", "Unity", "System", "TMPro", "GUPS")):
            continue
        if HINT.search(rstr(k + C_NAME, 96)) and is_component(k):
            cands.append(k)
    log("%d candidate classes" % len(cands))
    if not cands:
        return []

    managers = [k for k in class_list() if valid(k)
                and MANAGER_HINT.search(rstr(k + C_NAME, 96))
                and not rstr(k + C_NS, 64).startswith(("UnityEngine", "System", "Unity"))][:4000]

    found = []
    for k in cands:
        nm = rstr(k + C_NAME, 96)
        hp = maxhp = team = namef = -1
        for fname, off, t, _ in field_list(k):
            if t in (TYPE_R4, TYPE_R8):
                if hp < 0 and HP_RE.search(fname):
                    hp = off
                elif maxhp < 0 and MAXHP_RE.search(fname):
                    maxhp = off
            elif t == TYPE_I4 and team < 0 and TEAM_RE.search(fname):
                team = off
            elif t == TYPE_STRING and namef < 0 and NAME_RE.search(fname):
                namef = off

        list_field = owner = None
        for owner_cls in [k] + managers:
            sf = statics(owner_cls)
            if not valid(sf):
                continue
            for fname, off, t, attr in field_list(owner_cls):
                if off > 0x400:
                    continue
                p = rq(sf + off)
                if not is_list_obj(p):
                    continue
                first = rq(rq(p + 0x10))
                if valid(first) and HINT.search(rstr(rq(first) + C_NAME, 96)):
                    list_field, owner = fname, owner_cls
                    break
            if list_field:
                break

        local = 0
        sf = statics(k)
        if valid(sf):
            for fname, off, t, attr in field_list(k):
                if off <= 0x100:
                    p = rq(sf + off)
                    if valid(p) and rq(p) == k:
                        local = off
                        break

        score = (10 if list_field else 0) + (3 if hp >= 0 else 0) + (2 if local else 0) + (1 if team >= 0 else 0)
        if score:
            found.append((score, k, nm, list_field, owner, hp, maxhp, team, namef, local))

    found.sort(key=lambda x: -x[0])
    return found

def pick(found):
    log("\n=== candidates ===")
    for i, f in enumerate(found[:20], 1):
        log("%2d) %-28s hp:%-14s list:%-18s team:%s" %
            (i, f[2], "yes" if f[5] >= 0 else "-", f[3] or "-", "yes" if f[7] >= 0 else "-"))
    while True:
        try:
            n = int(input("\nPick a number (ENTER = 1): ") or "1")
            return found[n - 1]
        except Exception:
            log("bad input")

def transform_of(comp):
    go = rq(comp + field_off(CLS_COMPONENT, "m_GameObject"))
    if not valid(go):
        return 0
    arr = rq(go + field_off(CLS_GAMEOBJECT, "m_Component"))
    if not valid(arr):
        return 0
    pair = rq(arr + 0x20)
    return rq(pair) if valid(pair) else 0

def qnorm(q):
    l = math.sqrt(q[0]**2 + q[1]**2 + q[2]**2 + q[3]**2)
    return (0., 0., 0., 1.) if l < 1e-6 else tuple(c / l for c in q)

def qmul(a, b):
    return (a[3]*b[0] + a[0]*b[3] + a[1]*b[2] - a[2]*b[1],
            a[3]*b[1] - a[0]*b[2] + a[1]*b[3] + a[2]*b[0],
            a[3]*b[2] + a[0]*b[1] - a[1]*b[0] + a[2]*b[3],
            a[3]*b[3] - a[0]*b[0] - a[1]*b[1] - a[2]*b[2])

def qrot(q, v):
    x, y, z, w = q
    vx, vy, vz = v
    tx = 2*(y*vz - z*vy); ty = 2*(z*vx - x*vz); tz = 2*(x*vy - y*vx)
    return (vx + w*tx + (y*tz - z*ty), vy + w*ty + (z*tx - x*tz), vz + w*tz + (x*ty - y*tx))

def world_rot(tf, d=0):
    if not tf or d > 48 or OFF_LROT < 0:
        return (0., 0., 0., 1.)
    lq = qnorm((rf(tf + OFF_LROT), rf(tf + OFF_LROT + 4), rf(tf + OFF_LROT + 8), rf(tf + OFF_LROT + 12)))
    fa = rq(tf + OFF_FATHER) if OFF_FATHER >= 0 else 0
    return lq if not valid(fa) else qnorm(qmul(world_rot(fa, d + 1), lq))

def world_pos(tf, d=0):
    if not tf or d > 48 or OFF_LPOS < 0:
        return (0., 0., 0.)
    lp = (rf(tf + OFF_LPOS), rf(tf + OFF_LPOS + 4), rf(tf + OFF_LPOS + 8))
    fa = rq(tf + OFF_FATHER) if OFF_FATHER >= 0 else 0
    if not valid(fa):
        return lp
    pp, rp = world_pos(fa, d + 1), world_rot(fa, d + 1)
    o = qrot(rp, lp)
    return (pp[0] + o[0], pp[1] + o[1], pp[2] + o[2])

def mat_view(pos, rot):
    x, y, z, w = qnorm(rot)
    r = [[1-2*(y*y+z*z), 2*(x*y-w*z), 2*(x*z+w*y), 0.],
         [2*(x*y+w*z), 1-2*(x*x+z*z), 2*(y*z-w*x), 0.],
         [2*(x*z-w*y), 2*(y*z+w*x), 1-2*(x*x+y*y), 0.],
         [0., 0., 0., 1.]]
    v = [[r[row][c] for row in range(4)] for c in range(4)]
    t = [sum(v[c][row]*pos[c] for c in range(3)) for row in range(3)]
    v[3][0], v[3][1], v[3][2] = -t[0], -t[1], -t[2]
    return v

def mat_persp(fov, aspect, zn=0.05, zf=5000.):
    f = 1. / math.tan(fov * .5)
    m = [[0.]*4 for _ in range(4)]
    m[0][0] = f / aspect; m[1][1] = f
    m[2][2] = -(zf + zn) / (zf - zn); m[2][3] = -1.
    m[3][2] = -(2*zf*zn) / (zf - zn)
    return m

def mat_mul(a, b):
    return [[sum(a[k][row]*b[c][k] for k in range(4)) for row in range(4)] for c in range(4)]

def w2s(vp, w, sw, sh):
    cx = vp[0][0]*w[0] + vp[1][0]*w[1] + vp[2][0]*w[2] + vp[3][0]
    cy = vp[0][1]*w[0] + vp[1][1]*w[1] + vp[2][1]*w[2] + vp[3][1]
    cz = vp[0][2]*w[0] + vp[1][2]*w[1] + vp[2][2]*w[2] + vp[3][2]
    cw = vp[0][3]*w[0] + vp[1][3]*w[1] + vp[2][3]*w[2] + vp[3][3]
    if cw <= 0.001:
        return None
    x, y, z = cx/cw, cy/cw, cz/cw
    if z < -1.2 or z > 1.2:
        return None
    return ((x*.5+.5)*sw, (1.-(y*.5+.5))*sh)

CAM = [0]
LOCK = threading.Lock()
SNAP = []
RUN = True
ESP_ON = True
SEL = None
OPT = {"box": True, "hp": True, "name": True, "dist": True, "snap": False, "on": True, "team": True}
MAXD = 250.0
MAXN = 300

def find_camera():
    table = rq(GOM + OBJ_OFF + 8)
    n = rq(GOM + OBJ_OFF)
    if not valid(table) or n > 5000000:
        return
    gof = field_off(CLS_GAMEOBJECT, "m_Name")
    best, bests = 0, -1e9
    for o in unpack_q(rb(table, n * 8)):
        if not valid(o) or rq(o) != CLS_CAMERA:
            continue
        s = 0.0
        if gof >= 0:
            go = rq(o + field_off(CLS_COMPONENT, "m_GameObject"))
            if valid(go) and "main" in rstr(rq(go + gof), 64).lower():
                s += 1000.0
        d = rf(o + 0x30)
        if -1000.0 < d < 1000.0:
            s += d
        if s > bests:
            best, bests = o, s
    CAM[0] = best
    log("camera:", hex(best) if best else "none")

def gather():
    while RUN:
        try:
            if not ESP_ON or not SEL:
                time.sleep(0.05); continue
            if not valid(CAM[0]):
                find_camera()
                if not CAM[0]:
                    time.sleep(1); continue
            ct = transform_of(CAM[0])
            if not ct:
                time.sleep(0.2); continue
            cpos, crot = world_pos(ct), world_rot(ct)
            _, k, nm, lf, owner, hp, maxhp, team, namef, local = SEL
            lteam = 0
            if local:
                sf = statics(k)
                if valid(sf):
                    lteam = rq(sf + local) & 0xFFFFFFFF
            objs = []
            if lf:
                sf = statics(owner)
                if valid(sf):
                    lst = rq(sf + field_off(owner, lf))
                    n = is_list_obj(lst)
                    if n:
                        objs = list(unpack_q(rb(rq(lst + 0x10) + 0x20, n * 8)))
            out = []
            for o in objs:
                if len(out) >= MAXN:
                    break
                if not valid(o):
                    continue
                tf = transform_of(o)
                if not tf:
                    continue
                p = world_pos(tf)
                if not all(abs(v) < 1e6 for v in p):
                    continue
                d = math.dist(p, cpos)
                if d > MAXD:
                    continue
                ns = rq(o + namef) if namef >= 0 else 0
                out.append({"p": p, "d": d,
                            "hp": rf(o + hp) if hp >= 0 else 0.,
                            "max": rf(o + maxhp) if maxhp >= 0 else 0.,
                            "team": ri(o + team) if team >= 0 else 0,
                            "lt": lteam,
                            "nm": rstr(ns, 40) if valid(ns) else ""})
            with LOCK:
                SNAP[:] = out
            time.sleep(0.07)
        except Exception:
            log("gather:", traceback.format_exc(limit=1).replace("\n", " "))
            time.sleep(0.3)

def set_clickthrough(hwnd, on):
    try:
        ex = u32.GetWindowLongW(hwnd, -20)
        u32.SetWindowLongW(hwnd, -20, (ex | 0x20 | 0x80000) if on else (ex & ~0x20))
    except Exception as e:
        log("clickthrough: %s" % e)

u32.GetParent.restype = wt.HWND
u32.GetParent.argtypes = [wt.HWND]
u32.GetWindowLongW.restype = ctypes.c_long
u32.GetWindowLongW.argtypes = [wt.HWND, ctypes.c_int]
u32.SetWindowLongW.restype = ctypes.c_long
u32.SetWindowLongW.argtypes = [wt.HWND, ctypes.c_int, ctypes.c_long]

CLS_COMPONENT = CLS_GAMEOBJECT = CLS_CAMERA = CLS_TRANSFORM = 0
OFF_LPOS = OFF_LROT = OFF_FATHER = -1
TRANSP = "#0a0a0a"
FOV = 60.0
ROOT = None
_prev = {}

VK_ON, VK_BOX, VK_HP, VK_NAME = 0x70, 0x71, 0x72, 0x73
VK_DIST, VK_SNAP, VK_TEAM, VK_FUP = 0x74, 0x75, 0x76, 0x77
VK_FDN, VK_PICK, VK_QUIT = 0x78, 0x2D, 0x2E

def resolve_classes():
    global CLS_COMPONENT, CLS_GAMEOBJECT, CLS_CAMERA, CLS_TRANSFORM
    global OFF_LPOS, OFF_LROT, OFF_FATHER
    need = {"Component": 0, "GameObject": 0, "Camera": 0, "Transform": 0}
    for k in class_list():
        if not valid(k):
            continue
        n = rstr(k + C_NAME, 64)
        if n in need and not need[n] and rstr(k + C_NS, 64).startswith("UnityEngine"):
            need[n] = k
    CLS_COMPONENT, CLS_GAMEOBJECT = need["Component"], need["GameObject"]
    CLS_CAMERA, CLS_TRANSFORM = need["Camera"], need["Transform"]
    log("classes comp=0x%X go=0x%X cam=0x%X tf=0x%X"
        % (CLS_COMPONENT, CLS_GAMEOBJECT, CLS_CAMERA, CLS_TRANSFORM))
    if not (CLS_COMPONENT and CLS_GAMEOBJECT and CLS_CAMERA and CLS_TRANSFORM):
        fail("Unity core classes not found")
    OFF_LPOS = field_off(CLS_TRANSFORM, "m_LocalPosition")
    OFF_LROT = field_off(CLS_TRANSFORM, "m_LocalRotation")
    OFF_FATHER = field_off(CLS_TRANSFORM, "m_Father")
    log("transform offsets pos=%d rot=%d father=%d" % (OFF_LPOS, OFF_LROT, OFF_FATHER))
    if OFF_LPOS < 0 or OFF_LROT < 0:
        fail("transform offsets not resolved")

def pressed(vk):
    s = bool(u32.GetAsyncKeyState(vk) & 0x8000)
    was = _prev.get(vk, False)
    _prev[vk] = s
    return s and not was

def hotkeys():
    global FOV, SEL, RUN, ESP_ON
    if pressed(VK_QUIT):
        RUN = False
        ESP_ON = False
        ROOT.quit()
    if pressed(VK_ON):
        OPT["on"] = not OPT["on"]
        ESP_ON = OPT["on"]
        log("esp", "on" if OPT["on"] else "off")
    if pressed(VK_BOX):
        OPT["box"] = not OPT["box"]
    if pressed(VK_HP):
        OPT["hp"] = not OPT["hp"]
    if pressed(VK_NAME):
        OPT["name"] = not OPT["name"]
    if pressed(VK_DIST):
        OPT["dist"] = not OPT["dist"]
    if pressed(VK_SNAP):
        OPT["snap"] = not OPT["snap"]
    if pressed(VK_TEAM):
        OPT["team"] = not OPT["team"]
    if pressed(VK_FUP):
        FOV = max(20.0, FOV - 2.0)
        log("fov", FOV)
    if pressed(VK_FDN):
        FOV = min(120.0, FOV + 2.0)
        log("fov", FOV)
    if pressed(VK_PICK):
        log("re-picking class ...")
        f = discover()
        if f:
            SEL = pick(f)

def draw(cv, vw, vh):
    if not valid(CAM[0]):
        find_camera()
        return
    ct = transform_of(CAM[0])
    if not ct:
        return
    cpos, crot = world_pos(ct), world_rot(ct)
    proj = mat_mul(mat_persp(math.radians(FOV), float(vw) / max(vh, 1)), mat_view(cpos, crot))
    with LOCK:
        snap = list(SNAP)
    cv.create_text(10, 10, anchor="nw", fill="#7d7d7d", font=("Consolas", 9),
                   text="robrun esp %s  %d ent  fov %.0f"
                        % ("ON" if OPT["on"] else "OFF", len(snap), FOV))
    for e in snap:
        if e["max"] > 0 and e["hp"] <= 0:
            continue
        s = w2s(proj, e["p"], vw, vh)
        if not s:
            continue
        x, y = s
        h = (1.8 * vh) / (2.0 * max(e["d"], 0.6) * math.tan(math.radians(FOV) * 0.5))
        h = max(6.0, min(h, 900.0))
        w = h * 0.42
        top, bot = y - h, y
        ally = OPT["team"] and e["lt"] and e["team"] == e["lt"]
        col = "#4dff88" if ally else "#ff5555"
        if OPT["box"]:
            cv.create_rectangle(x - w / 2, top, x + w / 2, bot, outline=col)
        if OPT["hp"] and e["max"] > 0:
            r = max(0.0, min(1.0, e["hp"] / e["max"]))
            cv.create_rectangle(x - w / 2 - 6, bot, x - w / 2 - 3, bot - h * r,
                                outline="", fill="#2ecc71")
            cv.create_rectangle(x - w / 2 - 6, top, x - w / 2 - 3, bot, outline="#202020")
        if OPT["name"] and e["nm"]:
            cv.create_text(x, top - 9, text=e["nm"][:20], fill=col, font=("Consolas", 9))
        if OPT["dist"]:
            cv.create_text(x, bot + 9, text="%dm" % int(e["d"]), fill="#c8c8c8",
                           font=("Consolas", 9))
        if OPT["snap"]:
            cv.create_line(vw / 2, vh, x, bot, fill="#4a4a4a")

def tick(cv, vw, vh):
    try:
        hotkeys()
        cv.delete("all")
        if OPT["on"]:
            draw(cv, vw, vh)
    except Exception:
        log("ui:", traceback.format_exc(limit=1).replace("\n", " "))
    ROOT.after(16, lambda: tick(cv, vw, vh))

def build_ui():
    global ROOT
    ROOT = tk.Tk()
    ROOT.overrideredirect(True)
    ROOT.attributes("-topmost", True)
    try:
        ROOT.attributes("-transparentcolor", TRANSP)
    except Exception:
        pass
    ROOT.configure(bg=TRANSP)
    vx, vy = u32.GetSystemMetrics(76), u32.GetSystemMetrics(77)
    vw, vh = u32.GetSystemMetrics(78), u32.GetSystemMetrics(79)
    ROOT.geometry("%dx%d+%d+%d" % (vw, vh, vx, vy))
    cv = tk.Canvas(ROOT, bg=TRANSP, highlightthickness=0, bd=0)
    cv.pack(fill="both", expand=True)
    ROOT.update_idletasks()
    hwnd = u32.GetParent(ROOT.winfo_id()) or ROOT.winfo_id()
    set_clickthrough(hwnd, True)
    ROOT.after(50, lambda: tick(cv, vw, vh))

def main():
    global SEL
    attach()
    resolve_classes()
    log("scanning for entity classes ...")
    found = discover()
    if not found:
        fail("no entity class found - send me the log")
    SEL = pick(found)
    log("using %s  hp=%d  list=%s" % (SEL[2], SEL[5], SEL[3] or "-"))
    find_camera()
    threading.Thread(target=gather, daemon=True).start()
    build_ui()
    log("overlay up - F1 toggle  F2 box  F3 hp  F4 name  F5 dist  F6 snap  F7/F8 fov  INS re-pick  DEL quit")
    ROOT.mainloop()
    log("closed")

if __name__ == "__main__":
    try:
        main()
    except SystemExit:
        raise
    except Exception:
        fail(traceback.format_exc())