import os, robrun_drv as d
r = d.get()
print("connected, read step =", r.step, "kernel base", hex(r._kbase))
print("eprocess offsets apl=%#x img=%#x pid=%#x" % (r._apl, r._img, r._pidoff))
r.set_pid(os.getpid())
peb = d._peb(os.getpid())
print("self peb", hex(peb), "ldr", r.read(peb + 0x18, 8).hex())
for pid, name in d.enum_pids():
    if name and "rob" in name.lower():
        r.set_pid(pid)
        b, s = r.module(pid, "GameAssembly.dll")
        print(name, pid, "GameAssembly", hex(b), hex(s))
        if b:
            print("header:", r.read(b, 2))
