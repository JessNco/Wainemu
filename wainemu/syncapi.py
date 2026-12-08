"""The API side of the scheduler (`wainemu.sched`): thread creation and end, waits, sleeps, yields,
events, semaphores, mutexes, waitable timers, I/O completion ports, wait completion packets,
thread suspension and contexts, and TLS slots kept in the TEB as on Windows.

Each handler answers the way Windows does for a thread of the emulated process. A call that has
to wait parks the calling thread (`Sched.block`); the switch to another thread happens once the
call has returned to the guest (`Sched.after_api`), and the parked thread later gets the call's
real result in RAX.
"""
from __future__ import annotations

import struct

from speakeasy.windows import objman

from . import sched as S

CONTEXT_AMD64 = 0x100000
CONTEXT_CONTROL = 0x1
CONTEXT_INTEGER = 0x2
CONTEXT_FLOATING_POINT = 0x8
CREATE_WAITABLE_TIMER_MANUAL_RESET = 1
FILE_SKIP_COMPLETION_PORT_ON_SUCCESS = 1
INVALID_HANDLE_VALUE = 0xFFFFFFFFFFFFFFFF
ERROR_NOT_FOUND = 1168
STATUS_PENDING = 0x103

CTX_INT = [("rax", 0x78), ("rcx", 0x80), ("rdx", 0x88), ("rbx", 0x90), ("rbp", 0xA0), ("rsi", 0xA8),
           ("rdi", 0xB0), ("r8", 0xB8), ("r9", 0xC0), ("r10", 0xC8), ("r11", 0xD0), ("r12", 0xD8),
           ("r13", 0xE0), ("r14", 0xE8), ("r15", 0xF0)]


def install(sess, table):
    emu, se = sess.emu, sess.se
    sch = S.Sched(sess, quantum=sess.budget_quantum, drift_blocks=sess.budget_drift)
    sess.sched = sch
    sch.mutexes = []

    def rd(addr, n):
        return bytes(se.mem_read(addr, n))

    def q(addr):
        return struct.unpack("<Q", rd(addr, 8))[0]

    def d(addr):
        return struct.unpack("<I", rd(addr, 4))[0]

    def wq(addr, v):
        if addr:
            se.mem_write(addr, struct.pack("<Q", v & 0xFFFFFFFFFFFFFFFF))

    def wd(addr, v):
        if addr:
            se.mem_write(addr, struct.pack("<I", v & 0xFFFFFFFF))

    def obj_of(h):
        return emu.get_handle_table().get(h)

    def ms_of(v):
        v &= 0xFFFFFFFF
        return None if v == S.INFINITE else v

    def nt_deadline(ptr):
        """An NT timeout: NULL is infinite; negative is relative, in 100 ns; positive is absolute FILETIME."""
        if not ptr:
            return None
        v = struct.unpack("<q", rd(ptr, 8))[0]
        if v < 0:
            return sch.now() + (-v + 9999) // 10000
        if v == 0:
            return sch.now()
        k = sch.k32()
        if k is not None:
            now_ft = k.boot_time + k.tick_counter * 10000
            return sch.now() + max(0, (v - now_ft + 9999) // 10000)
        return sch.now()

    # ------------------------------------------------------------------ the last error lives in the TEB
    # The engine keeps it in a Python field only; code that reads TEB+0x68 directly (Go's system call
    # path, inlined GetLastError) then sees a stale value. Keep the two the same.
    def set_last_error(code):
        th = emu.curr_thread
        if th is None:
            return
        th.last_error = code
        teb = getattr(getattr(th, "teb", None), "address", None)
        if teb:
            try:
                se.mem_write(teb + 0x68, struct.pack("<I", (code or 0) & 0xFFFFFFFF))
            except Exception:  # noqa: BLE001
                pass

    def get_last_error():
        th = emu.curr_thread
        if th is None:
            return None
        teb = getattr(getattr(th, "teb", None), "address", None)
        if teb:
            try:
                return d(teb + 0x68)
            except Exception:  # noqa: BLE001
                pass
        return th.last_error
    emu.set_last_error = set_last_error
    emu.get_last_error = get_last_error

    # ------------------------------------------------------------------ creation (every path into the engine)
    orig_create = emu.create_thread

    def create_thread(addr, ctx, proc_obj, name=None, *, is_suspended=False):
        h, obj = orig_create(addr, ctx, proc_obj, name, is_suspended=is_suspended)
        if obj is not None and sch.adopted and (proc_obj is None or proc_obj is emu.get_current_process()):
            sch.adopt_created(h, obj, addr, ctx or 0, is_suspended)
        return h, obj
    emu.create_thread = create_thread

    # ------------------------------------------------------------------ after every API call: pending switches
    orig_dispatch = emu.dispatch_api_call

    def dispatch_api_call(dll, name):
        orig_dispatch(dll, name)
        if sch.pending is not None and not emu.is_run_complete and not emu.is_emu_complete:
            sch.after_api()
        else:
            sch.pending = None
    emu.dispatch_api_call = dispatch_api_call

    # ------------------------------------------------------------------ waits
    def wait_single(name, func, argv):
        h, ms = argv[0], ms_of(argv[1])
        o = obj_of(h)
        if o is None:
            if (h & 0xFFFFFFFFFFFFFFFF) == INVALID_HANDLE_VALUE or h == 0xFFFFFFFF:
                # Go's usleep on old systems: WaitForSingleObject(INVALID_HANDLE_VALUE, ms) is a sleep.
                o = None
            else:
                emu.set_last_error(S.ERROR_INVALID_HANDLE)
                return S.WAIT_FAILED
        if ms == 0:
            w = S.Wait(sch, [o] if o is not None else [], deadline=sch.now())
            r = w.try_complete(sch, sch.cur)
            return S.WAIT_TIMEOUT if r is None else r
        return sch.block(S.Wait(sch, [o] if o is not None else [], deadline=sch.deadline_after(ms)))

    def wait_multiple(name, func, argv):
        n, arr, wait_all, ms = argv[0] & 0xFFFFFFFF, argv[1], argv[2] & 0xFFFFFFFF, ms_of(argv[3])
        if not 0 < n <= 64 or not arr:
            emu.set_last_error(S.ERROR_INVALID_PARAMETER)
            return S.WAIT_FAILED
        objs = []
        for h in struct.unpack(f"<{n}Q", rd(arr, 8 * n)):
            o = obj_of(h)
            if o is None:
                emu.set_last_error(S.ERROR_INVALID_HANDLE)
                return S.WAIT_FAILED
            objs.append(o)
        w = S.Wait(sch, objs, wait_all=bool(wait_all), deadline=sch.deadline_after(ms))
        if ms == 0:
            r = w.try_complete(sch, sch.cur)
            return S.WAIT_TIMEOUT if r is None else r
        return sch.block(w)

    table.replace("kernel32", "WaitForSingleObject", wait_single, argc=2)
    table.replace("kernel32", "WaitForSingleObjectEx", wait_single, argc=3)
    table.replace("kernel32", "WaitForMultipleObjects", wait_multiple, argc=4)
    table.replace("kernel32", "WaitForMultipleObjectsEx", wait_multiple, argc=5)

    def nt_wait_single(name, func, argv):
        h, _alertable, tptr = argv[0], argv[1], argv[2]
        o = obj_of(h)
        if o is None:
            return S.STATUS_INVALID_HANDLE
        return sch.block(S.Wait(sch, [o], deadline=nt_deadline(tptr), nt=True), placeholder=S.STATUS_TIMEOUT)

    def nt_wait_multiple(name, func, argv):
        n, arr, wtype, _alertable, tptr = argv[0] & 0xFFFFFFFF, argv[1], argv[2] & 0xFFFFFFFF, argv[3], argv[4]
        if not 0 < n <= 64:
            return 0xC000000D
        objs = [obj_of(h) for h in struct.unpack(f"<{n}Q", rd(arr, 8 * n))]
        if any(o is None for o in objs):
            return S.STATUS_INVALID_HANDLE
        return sch.block(S.Wait(sch, objs, wait_all=(wtype == 0), deadline=nt_deadline(tptr), nt=True),
                         placeholder=S.STATUS_TIMEOUT)

    for p in ("Nt", "Zw"):
        table.replace("ntdll", p + "WaitForSingleObject", nt_wait_single, argc=3)
        table.replace("ntdll", p + "WaitForMultipleObjects", nt_wait_multiple, argc=5)

    # ------------------------------------------------------------------ sleeps and yields
    def sleep(name, func, argv):
        ms = ms_of(argv[0])
        sess.ui_answers["sleep"] += 1
        if ms == 0:
            sch.pending = "yield"
            return 0
        sch.block(S.Wait(sch, [], deadline=sch.deadline_after(ms), timeout_value=0))
        return 0
    table.replace("kernel32", "Sleep", sleep, argc=1)

    def sleep_ex(name, func, argv):
        ms = ms_of(argv[0])
        sess.ui_answers["sleep"] += 1
        if ms == 0:
            sch.pending = "yield"
            return 0
        sch.block(S.Wait(sch, [], deadline=sch.deadline_after(ms), timeout_value=0))
        return 0
    table.replace("kernel32", "SleepEx", sleep_ex, argc=2)

    def delay_execution(name, func, argv):
        sess.ui_answers["sleep"] += 1
        dl = nt_deadline(argv[1])
        if dl is None or dl > sch.now():
            sch.block(S.Wait(sch, [], deadline=dl, nt=True, timeout_value=S.STATUS_SUCCESS))
        else:
            sch.pending = "yield"
        return S.STATUS_SUCCESS
    for p in ("Nt", "Zw"):
        table.replace("ntdll", p + "DelayExecution", delay_execution, argc=2)

    def yield_(value):
        def cb(name, func, argv):
            sch.pending = "yield"
            return value
        return cb
    table.replace("kernel32", "SwitchToThread", yield_(1), argc=0)
    table.replace("ntdll", "NtYieldExecution", yield_(S.STATUS_SUCCESS), argc=0)
    table.replace("ntdll", "ZwYieldExecution", yield_(S.STATUS_SUCCESS), argc=0)

    # ------------------------------------------------------------------ thread end and state
    def exit_thread(name, func, argv):
        sch.finish_thread(sch.cur, argv[0] & 0xFFFFFFFF)
        sch.pending = "exit"
        return 0
    table.replace("kernel32", "ExitThread", exit_thread, argc=1)
    table.replace("ntdll", "RtlExitUserThread", exit_thread, argc=1)

    def terminate_thread(name, func, argv):
        h, code = argv[0], argv[1] & 0xFFFFFFFF
        nt = name.split(".")[-1].startswith(("Nt", "Zw"))
        if nt and h == 0:
            h = S.CURRENT_THREAD
        o = obj_of(h)
        t = sch.thread_of(o) if isinstance(o, objman.Thread) else None
        if t is None:
            if not isinstance(o, objman.Thread):
                emu.set_last_error(S.ERROR_INVALID_HANDLE)
                return S.STATUS_INVALID_HANDLE if nt else 0
            return S.STATUS_SUCCESS if nt else 1
        if t.state != "done":
            sch.finish_thread(t, code)
            if t is sch.cur:
                sch.pending = "exit"
        return S.STATUS_SUCCESS if nt else 1
    table.replace("kernel32", "TerminateThread", terminate_thread, argc=2)
    table.replace("ntdll", "NtTerminateThread", terminate_thread, argc=2)
    table.replace("ntdll", "ZwTerminateThread", terminate_thread, argc=2)

    def exit_code_thread(name, func, argv):
        o = obj_of(argv[0])
        if not isinstance(o, objman.Thread):
            emu.set_last_error(S.ERROR_INVALID_HANDLE)
            return 0
        t = sch.thread_of(o)
        code = S.STILL_ACTIVE
        if t is not None and t.state == "done":
            code = t.exit_code
        elif t is None and getattr(o, "exit_code", None) is not None:
            code = o.exit_code
        wd(argv[1], code)
        return 1
    table.replace("kernel32", "GetExitCodeThread", exit_code_thread, argc=2)

    def suspend_thread(name, func, argv):
        o = obj_of(argv[0])
        t = sch.thread_of(o) if isinstance(o, objman.Thread) else None
        if t is None:
            return func(argv)
        if t.state == "done":
            return 0xFFFFFFFF
        prev = t.suspend
        t.suspend += 1
        if t is sch.cur:
            sch.pending = "yield"
        return prev

    def resume_thread(name, func, argv):
        o = obj_of(argv[0])
        t = sch.thread_of(o) if isinstance(o, objman.Thread) else None
        if t is None:
            return func(argv)
        prev = t.suspend
        if t.suspend > 0:
            t.suspend -= 1
        return prev
    table.replace("kernel32", "SuspendThread", suspend_thread, argc=1)
    table.replace("kernel32", "ResumeThread", resume_thread, argc=1)

    def get_ctx(name, func, argv):
        o = obj_of(argv[0])
        t = sch.thread_of(o) if isinstance(o, objman.Thread) else None
        if t is None or t is sch.cur or t.ctx is None:
            return func(argv)
        c, ctx = argv[1], t.ctx
        flags = d(c + 0x30)
        if flags & CONTEXT_CONTROL:
            se.mem_write(c + 0x38, struct.pack("<H", 0x33))
            se.mem_write(c + 0x42, struct.pack("<H", 0x2B))
            wd(c + 0x44, ctx["eflags"])
            wq(c + 0x98, ctx["rsp"])
            wq(c + 0xF8, ctx["rip"])
        if flags & CONTEXT_INTEGER & 0xFF:
            for reg, off in CTX_INT:
                wq(c + off, ctx[reg])
        if flags & CONTEXT_FLOATING_POINT & 0xFF:
            wd(c + 0x34, ctx["mxcsr"])
            for i, v in enumerate(ctx["xmm"]):
                se.mem_write(c + 0x1A0 + 16 * i, v.to_bytes(16, "little"))
        return 1

    def set_ctx(name, func, argv):
        o = obj_of(argv[0])
        t = sch.thread_of(o) if isinstance(o, objman.Thread) else None
        if t is None or t is sch.cur or t.ctx is None:
            return func(argv)
        c, ctx = argv[1], t.ctx
        flags = d(c + 0x30)
        if flags & CONTEXT_CONTROL:
            ctx["eflags"] = d(c + 0x44)
            ctx["rsp"] = q(c + 0x98)
            ctx["rip"] = q(c + 0xF8)
        if flags & CONTEXT_INTEGER & 0xFF:
            for reg, off in CTX_INT:
                ctx[reg] = q(c + off)
        if flags & CONTEXT_FLOATING_POINT & 0xFF:
            ctx["mxcsr"] = d(c + 0x34)
            ctx["xmm"] = [int.from_bytes(rd(c + 0x1A0 + 16 * i, 16), "little") for i in range(16)]
        if t.state == "waiting":
            # A thread whose context is set while it waits continues there, as after an APC.
            t.state, t.wait = "ready", None
        return 1
    table.replace("kernel32", "GetThreadContext", get_ctx, argc=2)
    table.replace("kernel32", "SetThreadContext", set_ctx, argc=2)

    # ------------------------------------------------------------------ events
    def event_post(signal):
        def cb(name, argv, ret):
            o = obj_of(argv[0])
            if isinstance(o, objman.Event):
                o._wn_due = None
            return None
        return cb
    for api in ("SetEvent", "ResetEvent", "PulseEvent"):
        table.post("kernel32", api, event_post(api == "SetEvent"))

    def nt_set_event(name, func, argv):
        o = obj_of(argv[0])
        if not isinstance(o, objman.Event):
            return S.STATUS_INVALID_HANDLE
        prev = 1 if o.signaled else 0
        o.signaled = not name.endswith(("ResetEvent", "ClearEvent"))
        if len(argv) > 1 and argv[1] and not name.endswith("ClearEvent"):
            wd(argv[1], prev)
        return S.STATUS_SUCCESS
    for p in ("Nt", "Zw"):
        table.replace("ntdll", p + "SetEvent", nt_set_event, argc=2)
        table.replace("ntdll", p + "ResetEvent", nt_set_event, argc=2)
        table.replace("ntdll", p + "ClearEvent", nt_set_event, argc=1)

    # ------------------------------------------------------------------ semaphores
    def semaphore_post(init_idx, max_idx):
        def cb(name, argv, ret):
            o = obj_of(ret) if ret else None
            if isinstance(o, objman.Semaphore) and not hasattr(o, "_wn_count"):
                o._wn_count = argv[init_idx] & 0xFFFFFFFF
                o._wn_max = argv[max_idx] & 0xFFFFFFFF
            return None
        return cb
    for api in ("CreateSemaphoreA", "CreateSemaphoreW", "CreateSemaphoreExA", "CreateSemaphoreExW"):
        table.post("kernel32", api, semaphore_post(1, 2))

    def release_semaphore(name, func, argv):
        o = obj_of(argv[0])
        if not isinstance(o, objman.Semaphore):
            emu.set_last_error(S.ERROR_INVALID_HANDLE)
            return 0
        n = argv[1] & 0xFFFFFFFF
        cnt, mx = getattr(o, "_wn_count", 0), getattr(o, "_wn_max", 0x7FFFFFFF)
        if n == 0 or cnt + n > mx:
            emu.set_last_error(S.ERROR_TOO_MANY_POSTS)
            return 0
        wd(argv[2], cnt)
        o._wn_count = cnt + n
        return 1
    table.replace("kernel32", "ReleaseSemaphore", release_semaphore, argc=3)

    # ------------------------------------------------------------------ mutexes
    def mutex_post(owner_of):
        def cb(name, argv, ret):
            o = obj_of(ret) if ret else None
            if isinstance(o, objman.Mutant) and o not in sch.mutexes:
                sch.mutexes.append(o)
                if owner_of(argv) and emu.get_last_error() != 183:     # not ERROR_ALREADY_EXISTS
                    o._wn_owner, o._wn_rec = sch.cur, 1
            return None
        return cb
    for api in ("CreateMutexA", "CreateMutexW"):
        table.post("kernel32", api, mutex_post(lambda a: a[1] & 0xFFFFFFFF))
    for api in ("CreateMutexExA", "CreateMutexExW"):
        table.post("kernel32", api, mutex_post(lambda a: a[2] & 1))

    def release_mutex(name, func, argv):
        o = obj_of(argv[0])
        if not isinstance(o, objman.Mutant):
            return func(argv)
        if getattr(o, "_wn_owner", None) is not sch.cur:
            if getattr(o, "_wn_owner", None) is None and o not in sch.mutexes:
                return func(argv)
            emu.set_last_error(S.ERROR_NOT_OWNER)
            return 0
        o._wn_rec -= 1
        if o._wn_rec <= 0:
            o._wn_owner, o._wn_rec = None, 0
        return 1
    table.replace("kernel32", "ReleaseMutex", release_mutex, argc=1)

    # ------------------------------------------------------------------ waitable timers
    def timer_post(flags_idx, manual_flag):
        def cb(name, argv, ret):
            o = obj_of(ret) if ret else None
            if isinstance(o, objman.Event):
                manual = bool(argv[flags_idx] & manual_flag) if flags_idx is not None else False
                o.manual_reset = manual
                o.signaled = False
                o._wn_due = None
                o._wn_timer = True
            return None
        return cb
    for api in ("CreateWaitableTimerA", "CreateWaitableTimerW"):
        table.post("kernel32", api, timer_post(1, 0xFFFFFFFF))
    for api in ("CreateWaitableTimerExA", "CreateWaitableTimerExW"):
        table.post("kernel32", api, timer_post(2, CREATE_WAITABLE_TIMER_MANUAL_RESET))

    def set_timer(name, func, argv):
        o = obj_of(argv[0])
        if not isinstance(o, objman.Event):
            emu.set_last_error(S.ERROR_INVALID_HANDLE)
            return 0
        due = nt_deadline(argv[1]) if argv[1] else sch.now()
        o._wn_due = due
        o._wn_period = argv[2] & 0xFFFFFFFF
        o.signaled = False
        return 1
    table.replace("kernel32", "SetWaitableTimer", set_timer, argc=6)
    table.replace("kernel32", "SetWaitableTimerEx", set_timer, argc=7)

    def cancel_timer(name, func, argv):
        o = obj_of(argv[0])
        if isinstance(o, objman.Event):
            o._wn_due = None
        return 1
    table.replace("kernel32", "CancelWaitableTimer", cancel_timer, argc=1)

    # ------------------------------------------------------------------ I/O completion ports
    def port_obj(h):
        o = obj_of(h)
        return o if o is not None and hasattr(o, "_wn_queue") else None

    def create_port(name, func, argv):
        fh, existing, key = argv[0], argv[1], argv[2]
        if existing:
            p = port_obj(existing)
            if p is None:
                emu.set_last_error(S.ERROR_INVALID_PARAMETER)
                return 0
            ph = existing
        else:
            p = S.IoPort()
            p._wn_queue = []
            p._wn_assoc = []
            p.ref_cnt, p.id, p.name, p.address = 0, 0, "", None
            ph = emu.get_handle_table().new_handle(p)
        if fh not in (0, INVALID_HANDLE_VALUE, 0xFFFFFFFF):
            sch.iocp_assoc[fh] = (p, key)
        return ph
    table.replace("kernel32", "CreateIoCompletionPort", create_port, argc=4)

    def post_port(name, func, argv):
        p = port_obj(argv[0])
        if p is None:
            emu.set_last_error(S.ERROR_INVALID_HANDLE)
            return 0
        p._wn_queue.append((argv[1] & 0xFFFFFFFF, argv[2], argv[3], 0))
        return 1
    table.replace("kernel32", "PostQueuedCompletionStatus", post_port, argc=4)

    def port_ready(p):
        for pk in list(getattr(p, "_wn_assoc", ())):
            pk.poll()
        return bool(p._wn_queue)

    def gqcs(name, func, argv):
        p = port_obj(argv[0])
        if p is None:
            emu.set_last_error(S.ERROR_INVALID_HANDLE)
            return 0
        pbytes, pkey, pov, ms = argv[1], argv[2], argv[3], ms_of(argv[4])

        def take(t):
            if not port_ready(p):
                return None
            nbytes, key, ov, status = p._wn_queue.pop(0)
            wd(pbytes, nbytes)
            wq(pkey, key)
            wq(pov, ov)
            if status:
                emu.set_last_error(status)
                return 0
            return 1
        w = S.Wait(sch, None, deadline=sch.deadline_after(ms) if ms != 0 else sch.now(), special=take)
        w.port = p
        r = sch.block(w, placeholder=0)
        if r == S.WAIT_TIMEOUT and w.deadline is not None and sch.cur.state != "waiting":
            wq(pov, 0)
            emu.set_last_error(S.WAIT_TIMEOUT)
            return 0
        if sch.cur.state == "waiting":
            w.timeout_value = 0
            orig_try = w.try_complete

            def try_complete(sc, t):
                r2 = orig_try(sc, t)
                if r2 == S.WAIT_TIMEOUT:
                    wq(pov, 0)
                    emu.set_last_error(S.WAIT_TIMEOUT)
                    return 0
                return r2
            w.try_complete = try_complete
        return r
    table.replace("kernel32", "GetQueuedCompletionStatus", gqcs, argc=5)

    def gqcs_ex(name, func, argv):
        p = port_obj(argv[0])
        if p is None:
            emu.set_last_error(S.ERROR_INVALID_HANDLE)
            return 0
        entries, count, premoved, ms = argv[1], argv[2] & 0xFFFFFFFF, argv[3], ms_of(argv[4])

        def take(t):
            if not port_ready(p):
                return None
            n = 0
            while p._wn_queue and n < count:
                nbytes, key, ov, status = p._wn_queue.pop(0)
                # OVERLAPPED_ENTRY: lpCompletionKey, lpOverlapped, Internal, dwNumberOfBytesTransferred
                se.mem_write(entries + 32 * n, struct.pack("<QQQI4x", key, ov, status, nbytes))
                n += 1
            wd(premoved, n)
            return 1
        w = S.Wait(sch, None, deadline=sch.deadline_after(ms) if ms != 0 else sch.now(), special=take)
        w.port = p
        orig_try = w.try_complete

        def try_complete(sc, t):
            r2 = orig_try(sc, t)
            if r2 == S.WAIT_TIMEOUT:
                wd(premoved, 0)
                emu.set_last_error(S.WAIT_TIMEOUT)
                return 0
            return r2
        w.try_complete = try_complete
        return sch.block(w, placeholder=0)
    table.replace("kernel32", "GetQueuedCompletionStatusEx", gqcs_ex, argc=6)

    def set_completion_modes(name, func, argv):
        if argv[1] & FILE_SKIP_COMPLETION_PORT_ON_SUCCESS:
            sch.skip_on_success.add(argv[0])
        return 1
    table.replace("kernel32", "SetFileCompletionNotificationModes", set_completion_modes, argc=2)

    # Wait completion packets (NtCreateWaitCompletionPacket and friends; Go's high-resolution netpoll sleep).
    def create_wait_packet(name, func, argv):
        pk = S.WaitPacket(sch)
        h = emu.get_handle_table().new_handle(pk)
        wq(argv[0], h)
        return S.STATUS_SUCCESS
    table.replace("ntdll", "NtCreateWaitCompletionPacket", create_wait_packet, argc=3)

    def associate_wait_packet(name, func, argv):
        pk, p, target = obj_of(argv[0]), port_obj(argv[1]), obj_of(argv[2])
        if not isinstance(pk, S.WaitPacket) or p is None or target is None:
            return S.STATUS_INVALID_HANDLE
        key, apc_ctx, status, info, already = argv[3], argv[4], argv[5] & 0xFFFFFFFF, argv[6], argv[7]
        if already:
            se.mem_write(already, b"\0")
        pk.associate(p, target, (info & 0xFFFFFFFF, key, apc_ctx, status))
        return S.STATUS_SUCCESS
    table.replace("ntdll", "NtAssociateWaitCompletionPacket", associate_wait_packet, argc=8)

    def cancel_wait_packet(name, func, argv):
        pk = obj_of(argv[0])
        if isinstance(pk, S.WaitPacket):
            was = pk.port is not None
            pk.cancel()
            return S.STATUS_SUCCESS if was else 0xC0000120     # STATUS_CANCELLED when nothing was pending
        return S.STATUS_INVALID_HANDLE
    table.replace("ntdll", "NtCancelWaitCompletionPacket", cancel_wait_packet, argc=2)

    # ------------------------------------------------------------------ TLS slots in the TEB
    def tls_alloc(name, func, argv):
        for i in range(1088):
            if i not in sch.tls_used:
                sch.tls_used.add(i)
                return i
        return 0xFFFFFFFF

    def tls_addr(i):
        teb = sch.cur.teb
        if i < 64:
            return teb + S.TEB_TLS_SLOTS + 8 * i
        exp = q(teb + S.TEB_TLS_EXPANSION)
        if not exp:
            exp = emu.mem_map(1024 * 8, tag="emu.tls.expansion")
            wq(teb + S.TEB_TLS_EXPANSION, exp)
        return exp + 8 * (i - 64)

    def tls_get(name, func, argv):
        i = argv[0] & 0xFFFFFFFF
        if i >= 1088:
            emu.set_last_error(S.ERROR_INVALID_PARAMETER)
            return 0
        emu.set_last_error(0)
        return q(tls_addr(i))

    def tls_set(name, func, argv):
        i = argv[0] & 0xFFFFFFFF
        if i >= 1088:
            emu.set_last_error(S.ERROR_INVALID_PARAMETER)
            return 0
        wq(tls_addr(i), argv[1])
        return 1

    def tls_free(name, func, argv):
        i = argv[0] & 0xFFFFFFFF
        if i not in sch.tls_used:
            emu.set_last_error(S.ERROR_INVALID_PARAMETER)
            return 0
        sch.tls_used.discard(i)
        for t in sch.threads:
            if i < 64:
                se.mem_write(t.teb + S.TEB_TLS_SLOTS + 8 * i, b"\0" * 8)
        return 1
    table.replace("kernel32", "TlsAlloc", tls_alloc, argc=0)
    table.replace("kernel32", "TlsGetValue", tls_get, argc=1)
    table.replace("kernel32", "TlsSetValue", tls_set, argc=2)
    table.replace("kernel32", "TlsFree", tls_free, argc=1)
    return sch
