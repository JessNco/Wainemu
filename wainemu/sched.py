"""Threads, waits and the simulated clock: a deterministic scheduler for the guest's own threads.

Speakeasy runs a created thread only after the creating thread's run has ended, and answers every
wait at once. A program whose threads cooperate (a Go runtime: scheduler threads, sysmon, a
garbage collector that stops the world; or any worker pool) then deadlocks or takes wrong
branches. Here every thread of the emulated process runs inside the one engine run:

- each thread has its own registers, its own stack and its own TEB (0x2000 bytes, so the TLS
  slots at TEB+0x1480 exist; GS points at the running thread's TEB);
- the running thread changes at a blocking wait (the waiting thread is parked and the next ready
  thread runs), at a yield, when a thread ends, and every `quantum` basic blocks (preemption);
- the next thread is always the first ready one after the current one in creation order, so two
  runs of the same input give the same interleaving;
- events, semaphores, mutexes, waitable timers, threads, I/O completion ports and wait completion
  packets have real wait semantics (auto-reset, counts, ownership, timeouts);
- the clock is simulated: it moves by 1 ms every `drift_blocks` blocks, by what sleeps ask for,
  and, when every thread waits, straight to the earliest timeout. Nothing reads the host clock.

If every thread waits with no timeout, nothing can happen any more: the run ends with the stop
reason `all_threads_waiting`.
"""
from __future__ import annotations

import struct

import unicorn as U
from unicorn import x86_const as X
from speakeasy.windows import objman

WAIT_OBJECT_0 = 0
WAIT_ABANDONED = 0x80
WAIT_TIMEOUT = 0x102
WAIT_IO_COMPLETION = 0xC0
WAIT_FAILED = 0xFFFFFFFF
INFINITE = 0xFFFFFFFF
STILL_ACTIVE = 259
STATUS_SUCCESS = 0
STATUS_TIMEOUT = 0x102
STATUS_INVALID_HANDLE = 0xC0000008
ERROR_INVALID_HANDLE = 6
ERROR_INVALID_PARAMETER = 87
ERROR_NOT_OWNER = 288
ERROR_TOO_MANY_POSTS = 298
ERROR_ABANDONED_WAIT_0 = 735
CURRENT_THREAD = 0xFFFFFFFFFFFFFFFE
CURRENT_PROCESS = 0xFFFFFFFFFFFFFFFF

TEB_SIZE = 0x2000
TEB_TLS_SLOTS = 0x1480
TEB_TLS_EXPANSION = 0x1780
TEB_AREA = 0x7FF00000          # per-thread TEBs below 4 GB (the GS descriptor base is 32 bits)
STACK_SIZE = 0x100000
GS_INDEX = 15

GPRS = [("rax", X.UC_X86_REG_RAX), ("rcx", X.UC_X86_REG_RCX), ("rdx", X.UC_X86_REG_RDX), ("rbx", X.UC_X86_REG_RBX),
        ("rsp", X.UC_X86_REG_RSP), ("rbp", X.UC_X86_REG_RBP), ("rsi", X.UC_X86_REG_RSI), ("rdi", X.UC_X86_REG_RDI),
        ("r8", X.UC_X86_REG_R8), ("r9", X.UC_X86_REG_R9), ("r10", X.UC_X86_REG_R10), ("r11", X.UC_X86_REG_R11),
        ("r12", X.UC_X86_REG_R12), ("r13", X.UC_X86_REG_R13), ("r14", X.UC_X86_REG_R14), ("r15", X.UC_X86_REG_R15)]
XMMS = [getattr(X, f"UC_X86_REG_XMM{i}") for i in range(16)]
OTHER = [("rip", X.UC_X86_REG_RIP), ("eflags", X.UC_X86_REG_EFLAGS), ("mxcsr", X.UC_X86_REG_MXCSR),
         ("fpcw", X.UC_X86_REG_FPCW)]


class GThread:
    def __init__(self, obj, seq, teb, stack_lo=0, stack_hi=0):
        self.obj = obj
        self.seq = seq
        self.teb = teb
        self.stack_lo, self.stack_hi = stack_lo, stack_hi
        self.ctx = None            # saved registers while not running
        self.state = "ready"       # ready | waiting | done
        self.suspend = 0
        self.wait = None           # Wait while state == "waiting"
        self.exit_code = None
        self.blocks = 0


class Wait:
    """A thread parked in a blocking call. `ready()` says whether it can return now; `finish()` gives
    the call's return value (and writes its out-parameters)."""

    def __init__(self, sched, objs, wait_all=False, deadline=None, nt=False, alertable=False, special=None,
                 timeout_value=None):
        self.objs = objs
        self.wait_all = wait_all
        self.deadline = deadline
        self.nt = nt
        self.special = special     # callable(thread) -> int | None, for completion ports
        # What the call returns when the deadline passes (a sleep returns 0, a wait WAIT_TIMEOUT).
        self.timeout_value = timeout_value if timeout_value is not None else (STATUS_TIMEOUT if nt else WAIT_TIMEOUT)

    def try_complete(self, sched, t):
        """Return the call's result if the wait is over (consuming what it waited for), else None."""
        if self.special is not None:
            r = self.special(t)
            if r is not None:
                return r
        elif self.objs:
            if self.wait_all:
                if all(sched.signaled(o, t) for o in self.objs):
                    for o in self.objs:
                        sched.consume(o, t)
                    return WAIT_OBJECT_0
            else:
                for i, o in enumerate(self.objs):
                    if sched.signaled(o, t):
                        sched.consume(o, t)
                        return WAIT_OBJECT_0 + i
        if self.deadline is not None and sched.now() >= self.deadline:
            return self.timeout_value
        return None


class Sched:
    def __init__(self, sess, quantum=100_000, drift_blocks=100_000):
        self.sess = sess
        self.emu = sess.emu
        self.uc = sess.uc
        self.quantum = quantum
        self.drift_blocks = drift_blocks
        self.threads: list[GThread] = []
        self.by_obj = {}
        self.cur: GThread | None = None
        self.pending = None            # "yield" | "block" | "exit": switch after the current API call
        self.slice_end = 0
        self.next_drift = drift_blocks
        self.switches = 0
        self.preemptions = 0
        self.clock_jumps = 0
        self.max_threads_seen = 0
        self.adopted = False
        self.exit_trap = None
        self.tls_used = set()
        self.next_teb = TEB_AREA
        self.free_tebs, self.free_stacks, self.retiring = [], [], []
        self.recycled = 0
        self.iocp_assoc = {}           # file or socket handle -> (port object, key)
        self.skip_on_success = set()   # handles with FILE_SKIP_COMPLETION_PORT_ON_SUCCESS
        self.deadlock = None
        self.run = None
        self.runs_seen = 0
        self.history = []              # describe() of earlier runs (a parent process, initializers)

    # ------------------------------------------------------------------ clock
    def k32(self):
        k = getattr(self, "_k32", None)
        if k is None:
            k = self._k32 = next((m for n, m in (getattr(self.emu.api, "mods", {}) or {}).items()
                                  if "kernel32" in str(n).lower()), None)
        return k

    def now(self) -> int:
        k = self.k32()
        return int(k.tick_counter) if k is not None else 0

    def advance(self, ms: int):
        k = self.k32()
        if k is not None and ms > 0:
            k.advance_clock(int(ms))

    def deadline_after(self, ms):
        if ms is None or ms == INFINITE:
            return None
        return self.now() + int(ms)

    # ------------------------------------------------------------------ TEBs and GS
    def _reclaim(self):
        """TEBs and stacks of ended threads become free once their thread is not the running one (a
        thread ends while still on its own stack). Programs that start a thread per task create
        hundreds over a run; without this the TEB area below 4 GB ran out (CreateThread failed)."""
        keep = []
        for t in self.retiring:
            if t is self.cur:
                keep.append(t)
                continue
            if t.teb:
                self.free_tebs.append(t.teb)
            if t.stack_lo:
                self.free_stacks.append(t.stack_lo)
            self.recycled += 1
        self.retiring = keep

    def _alloc_teb(self) -> int:
        self._reclaim()
        if self.free_tebs:
            teb = self.free_tebs.pop(0)
            self.uc.mem_write(teb, b"\0" * TEB_SIZE)
            return teb
        while self.next_teb + TEB_SIZE <= 0x7FFDE000:
            base = self.next_teb
            self.next_teb += TEB_SIZE
            if self.emu.get_address_map(base) is None and self.emu.get_address_map(base + TEB_SIZE - 1) is None:
                return self.emu.mem_map(TEB_SIZE, base=base, tag="emu.struct.TEB.thread")
        # The usual area is full of live threads' TEBs: take any free range below 4 GB, from the top down.
        base = TEB_AREA - TEB_SIZE
        while base >= 0x10000000:
            if self.emu.get_address_map(base) is None and self.emu.get_address_map(base + TEB_SIZE - 1) is None:
                return self.emu.mem_map(TEB_SIZE, base=base, tag="emu.struct.TEB.thread")
            base -= TEB_SIZE
        raise RuntimeError("no room for another TEB below 4 GB")

    def _alloc_stack(self) -> int:
        if self.free_stacks:
            stack = self.free_stacks.pop(0)
            self.uc.mem_write(stack, b"\0" * STACK_SIZE)
            return stack
        return self.emu.mem_map(STACK_SIZE, tag="emu.stack.thread")

    def _set_gs(self, teb: int):
        uc = self.uc
        gdtr = uc.reg_read(X.UC_X86_REG_GDTR)
        gdt = gdtr[1]
        off = gdt + GS_INDEX * 8
        ent = bytearray(uc.mem_read(off, 8))
        ent[2] = teb & 0xFF
        ent[3] = (teb >> 8) & 0xFF
        ent[4] = (teb >> 16) & 0xFF
        ent[7] = (teb >> 24) & 0xFF
        uc.mem_write(off, bytes(ent))
        sel = uc.reg_read(X.UC_X86_REG_GS)
        uc.reg_write(X.UC_X86_REG_GS, sel)
        uc.reg_write(X.UC_X86_REG_GS_BASE, teb)

    def _bind_teb(self, obj, teb):
        t = objman.TEB(self.emu, address=teb)
        obj.teb = t
        t.read_back()

    # ------------------------------------------------------------------ adoption of the first thread
    def new_run(self, run):
        """Forget the threads of the previous run (it has ended) and start over for `run`."""
        self.run = run
        if self.threads:
            self.runs_seen += 1
            self.history.append(self._describe())
            # The previous run has ended: all its TEBs and its own thread stacks are free again.
            for t in self.threads:
                if t.teb:
                    self.free_tebs.append(t.teb)
                if t.stack_lo:
                    self.free_stacks.append(t.stack_lo)
            self.retiring = []
        self.threads = []
        self.by_obj = {}
        self.cur = None
        self.pending = None
        self.iocp_assoc = {}
        self.skip_on_success = set()
        self.tls_used = set()
        self.mutexes = []

    def adopt_main(self):
        """Called at the first block of the program: the running thread becomes thread 0, with a full TEB."""
        self.adopted = True
        emu = self.emu
        obj = emu.get_current_thread()
        old = obj.teb.address if obj.teb else emu.gs_addr
        teb = self._alloc_teb()
        self.uc.mem_write(teb, bytes(self.uc.mem_read(old, 0x1000)))
        self.uc.mem_write(teb + 0x30, struct.pack("<Q", teb))
        self._bind_teb(obj, teb)
        self._set_gs(teb)
        rsp = self.uc.reg_read(X.UC_X86_REG_RSP)
        t = GThread(obj, 0, teb, stack_lo=0, stack_hi=0)
        self.threads.append(t)
        self.by_obj[id(obj)] = t
        self.cur = t
        self.slice_end = self.sess.stats["blocks"] + self.quantum
        # The thread-return trap: a thread's start routine returns here.
        if self.exit_trap is None:
            self.exit_trap = emu.mem_map(0x1000, tag="emu.wainemu.thread_return")
            self.uc.mem_write(self.exit_trap, b"\xcc" * 16)
            self.uc.hook_add(U.UC_HOOK_CODE, self._on_thread_return, None, self.exit_trap, self.exit_trap)
        # The first thread returns to the engine's end-of-run address; route it through the trap too,
        # so that the process lives on while other threads run (as on Windows).
        self.main_return = struct.unpack("<Q", bytes(self.uc.mem_read(rsp, 8)))[0]
        self.uc.mem_write(rsp, struct.pack("<Q", self.exit_trap))

    # ------------------------------------------------------------------ creation
    def adopt_created(self, handle, obj, start, param, suspended):
        """Take a thread the engine just created (and queued as a separate run) into the scheduler."""
        emu = self.emu
        for q in (emu.run_queue, emu.suspended_runs):
            for r in list(q):
                if getattr(r, "thread", None) is obj:
                    q.remove(r)
        teb = self._alloc_teb()
        stack = self._alloc_stack()
        hi = stack + STACK_SIZE
        main = self.threads[0]
        # TEB: a copy of the first thread's NT_TIB-and-after header, with this thread's own values.
        self.uc.mem_write(teb, bytes(self.uc.mem_read(main.teb, 0x80)))
        self.uc.mem_write(teb + 0x08, struct.pack("<QQ", hi, stack))           # StackBase, StackLimit
        self.uc.mem_write(teb + 0x30, struct.pack("<Q", teb))                  # Self
        pid = emu.get_current_process().id if emu.get_current_process() else 0
        self.uc.mem_write(teb + 0x40, struct.pack("<QQ", pid, obj.tid))        # ClientId
        self.uc.mem_write(teb + 0x58, b"\0" * 8)                               # ThreadLocalStoragePointer
        self.uc.mem_write(teb + 0x68, b"\0" * 4)                               # LastErrorValue
        tls_ptr = struct.unpack("<Q", bytes(self.uc.mem_read(main.teb + 0x58, 8)))[0]
        if tls_ptr:
            # Static TLS: this thread's own copy of the main thread's blocks (same layout).
            try:
                blocks = []
                for i in range(8):
                    p = struct.unpack("<Q", bytes(self.uc.mem_read(tls_ptr + 8 * i, 8)))[0]
                    if not p:
                        break
                    mm = emu.get_address_map(p)
                    size = (mm.base + mm.size - p) if mm else 0x100
                    nb = emu.mem_map(max(size, 8), tag="emu.tls.thread.data")
                    self.uc.mem_write(nb, bytes(self.uc.mem_read(p, size)))
                    blocks.append(nb)
                arr = emu.mem_map(8 * (len(blocks) + 1), tag="emu.tls.thread")
                self.uc.mem_write(arr, b"".join(struct.pack("<Q", b) for b in blocks) + b"\0" * 8)
                self.uc.mem_write(teb + 0x58, struct.pack("<Q", arr))
            except Exception:  # noqa: BLE001
                pass
        obj.stack_base, obj.stack_commit = hi, stack
        self._bind_teb(obj, teb)
        t = GThread(obj, len(self.threads), teb, stack, hi)
        sp = (hi - 0x40) & ~0xF
        sp -= 8
        self.uc.mem_write(sp, struct.pack("<Q", self.exit_trap))
        ctx = {name: 0 for name, _ in GPRS}
        ctx.update(rsp=sp, rcx=param, rdx=0, rip=start, eflags=0x202, mxcsr=0x1F80, fpcw=0x27F)
        ctx["xmm"] = [0] * 16
        t.ctx = ctx
        t.suspend = 1 if suspended else 0
        self.threads.append(t)
        self.by_obj[id(obj)] = t
        self.max_threads_seen = max(self.max_threads_seen, sum(1 for x in self.threads if x.state != "done"))
        self.sess.limit_note_threads = len(self.threads)
        return t

    # ------------------------------------------------------------------ registers
    def save(self, t: GThread):
        uc = self.uc
        ctx = {name: uc.reg_read(r) for name, r in GPRS}
        for name, r in OTHER:
            ctx[name] = uc.reg_read(r)
        ctx["xmm"] = [uc.reg_read(r) for r in XMMS]
        t.ctx = ctx

    def load(self, t: GThread):
        uc = self.uc
        ctx = t.ctx
        for name, r in GPRS:
            uc.reg_write(r, ctx[name])
        uc.reg_write(X.UC_X86_REG_EFLAGS, ctx["eflags"])
        uc.reg_write(X.UC_X86_REG_MXCSR, ctx["mxcsr"])
        uc.reg_write(X.UC_X86_REG_FPCW, ctx["fpcw"])
        for r, v in zip(XMMS, ctx["xmm"]):
            uc.reg_write(r, v)
        self._set_gs(t.teb)
        self.emu.set_current_thread(t.obj)
        uc.reg_write(X.UC_X86_REG_RIP, ctx["rip"])
        t.ctx = None

    # ------------------------------------------------------------------ object state
    def thread_of(self, obj):
        return self.by_obj.get(id(obj))

    def signaled(self, o, t) -> bool:
        if isinstance(o, objman.Thread):
            gt = self.thread_of(o)
            if gt is None:
                return getattr(o, "exit_code", None) is not None or getattr(o, "_wainemu_done", False)
            return gt.state == "done"
        if isinstance(o, objman.Semaphore):
            return getattr(o, "_wn_count", 0) > 0
        if isinstance(o, objman.Mutant):
            owner = getattr(o, "_wn_owner", None)
            return owner is None or owner is t
        if isinstance(o, objman.Event):
            due = getattr(o, "_wn_due", None)
            if due is not None and self.now() >= due:
                o.signaled = True
                period = getattr(o, "_wn_period", 0)
                o._wn_due = (due + period) if period else None
                self._timer_fired(o)
            return bool(o.signaled)
        if isinstance(o, WaitPacketHolder):
            return False
        if isinstance(o, objman.Process):
            return o is not self.emu.get_current_process()
        return True                     # objects without a model (files, processes, ...) are signaled

    def consume(self, o, t):
        if isinstance(o, objman.Event):
            if not o.manual_reset:
                o.signaled = False
        elif isinstance(o, objman.Semaphore):
            o._wn_count -= 1
        elif isinstance(o, objman.Mutant):
            o._wn_owner = t
            o._wn_rec = getattr(o, "_wn_rec", 0) + 1

    def _timer_fired(self, timer):
        """A timer that a wait completion packet watches queues its packet when it fires."""
        for pk in list(getattr(timer, "_wn_packets", ())):
            pk.fire()

    # ------------------------------------------------------------------ scheduling
    def runnable(self, t: GThread) -> bool:
        if t.state == "done" or t.suspend > 0:
            return False
        if t.state == "ready":
            return True
        r = t.wait.try_complete(self, t)
        if r is None:
            return False
        t.wait = None
        t.state = "ready"
        if t is self.cur and t.ctx is None:
            self.uc.reg_write(X.UC_X86_REG_RAX, r)
        else:
            t.ctx["rax"] = r
        return True

    def pick(self, include_current=True):
        """The next thread to run: the first runnable one after the current one, in creation order. When
        none is runnable, move the clock to the earliest timeout and look again."""
        n = len(self.threads)
        start = self.cur.seq if self.cur else 0
        for _ in range(2):
            for k in range(1, n + 1):
                t = self.threads[(start + k) % n]
                if t is self.cur and not include_current:
                    continue
                if self.runnable(t):
                    return t
            deadlines = [t.wait.deadline for t in self.threads
                         if t.state == "waiting" and t.suspend == 0 and t.wait.deadline is not None]
            deadlines += self._timer_deadlines()
            if not deadlines:
                return None
            target = min(deadlines)
            if target > self.now():
                self.clock_jumps += 1
                self.advance(target - self.now())
        return None

    def _timer_deadlines(self):
        """Timers that a waiting thread depends on (directly or through a completion port)."""
        out = []
        for t in self.threads:
            if t.state != "waiting" or t.suspend:
                continue
            for o in t.wait.objs or ():
                due = getattr(o, "_wn_due", None)
                if due is not None:
                    out.append(due)
            port = getattr(t.wait, "port", None)
            if port is not None:
                for pk in getattr(port, "_wn_assoc", ()):
                    due = getattr(pk.target, "_wn_due", None)
                    if due is not None:
                        out.append(due)
        return out

    def switch(self, nxt: GThread):
        cur = self.cur
        if nxt is cur:
            return
        if cur is not None and cur.state != "done" and cur.ctx is None:
            self.save(cur)
        self.cur = nxt
        self.load(nxt)
        self.switches += 1
        self.slice_end = self.sess.stats["blocks"] + self.quantum

    def reschedule(self, why):
        """Choose who runs next after the current thread blocked, yielded or ended."""
        cur = self.cur
        nxt = self.pick(include_current=True)
        if nxt is None:
            if all(t.state == "done" for t in self.threads):
                self._end_process()
                return
            self.deadlock = why
            self.sess.stop = {"reason": "all_threads_waiting",
                              "detail": "every thread waits with no timeout; nothing can happen any more"}
            self.sess.limit("all_threads_waiting", "every thread of the process waited with no timeout; the run ended")
            self.sess.se.stop()
            return
        if nxt is cur:
            if cur.ctx is not None:
                # It waited and its wait is over already (after a clock jump): continue it, with its result.
                self.load(cur)
            return
        self.switch(nxt)

    def _end_process(self):
        """Every thread has ended: continue at the engine's end-of-run address, which ends the run."""
        main = self.threads[0]
        if self.cur is not main:
            self.cur = main
            self._set_gs(main.teb)
            self.emu.set_current_thread(main.obj)
        self.uc.reg_write(X.UC_X86_REG_RIP, self.main_return)

    # ------------------------------------------------------------------ hooks into the run
    def on_block(self, addr, blocks):
        """From the block hook: a switch left pending by a direct system call, the clock drift and preemption."""
        if self.pending is not None:
            # A blocking call made with a `syscall` instruction: the thread's state is complete now, at
            # the first block after the instruction.
            self.slice_end = blocks + self.quantum
            self.after_api()
            return
        if blocks >= self.next_drift:
            self.next_drift = blocks + self.drift_blocks
            self.advance(1)
        if blocks >= self.slice_end and len(self.threads) > 1:
            self.slice_end = blocks + self.quantum
            if self._may_switch_here(addr):
                nxt = self.pick(include_current=False)
                if nxt is not None and nxt is not self.cur:
                    self.preemptions += 1
                    self.switch(nxt)

    def _may_switch_here(self, addr) -> bool:
        run = self.emu.curr_run
        if run is not None and run.guest_callbacks:
            return False
        if self.sess.section_of(addr) is None and self.sess._is_engine_pc(addr):
            return False
        return True

    def after_api(self):
        """After an API call has fully returned to the guest: act on a pending block, yield or exit."""
        why, self.pending = self.pending, None
        if why is None or self.sess._stopping:
            return
        run = self.emu.curr_run
        if run is not None and run.guest_callbacks and why != "exit":
            # Inside a guest callback (exception dispatch, ...): do not park; the wait times out.
            t = self.cur
            if t.state == "waiting":
                t.state, t.wait = "ready", None
                self.uc.reg_write(X.UC_X86_REG_RAX, WAIT_TIMEOUT)
            return
        if why == "block":
            self.save(self.cur)
        self.reschedule(why)

    def _on_thread_return(self, uc, addr, size, _ud):
        t = self.cur
        code = uc.reg_read(X.UC_X86_REG_RAX) & 0xFFFFFFFF
        self.finish_thread(t, code)
        self.reschedule("exit")

    def finish_thread(self, t, code):
        if t.state != "done":
            self.retiring.append(t)
        t.state = "done"
        t.exit_code = code
        t.ctx = None
        t.obj.exit_code = code
        t.obj._wainemu_done = True
        for o in self._owned_mutexes(t):
            o._wn_owner = None
            o._wn_rec = 0
            o._wn_abandoned = True

    def _owned_mutexes(self, t):
        return [o for o in getattr(self, "mutexes", []) if getattr(o, "_wn_owner", None) is t]

    # ------------------------------------------------------------------ blocking helpers for handlers
    def block(self, wait: Wait, placeholder=WAIT_TIMEOUT):
        """Park the current thread on `wait` (unless it can complete now). Returns the API's value."""
        t = self.cur
        r = wait.try_complete(self, t)
        if r is not None:
            return r
        t.state = "waiting"
        t.wait = wait
        self.pending = "block"
        return placeholder

    def describe(self):
        d = self._describe()
        if self.history:
            d["earlier_runs"] = self.history[:16]
        return d

    def _describe(self):
        return {"threads": len(self.threads), "most_alive_at_once": self.max_threads_seen,
                "switches": self.switches, "preemptions": self.preemptions,
                "clock_jumps": self.clock_jumps, "quantum_blocks": self.quantum,
                "tebs_and_stacks_reused": self.recycled,
                "drift_blocks_per_ms": self.drift_blocks,
                "simulated_ms": self.now(),
                "states": [{"seq": t.seq, "state": t.state, "exit_code": t.exit_code} for t in self.threads[:64]]}


class WaitPacketHolder:
    """Marker base for objects that are never signaled by themselves."""


class IoPort(WaitPacketHolder):
    pass


class WaitPacket(WaitPacketHolder):
    """NtCreateWaitCompletionPacket: when `target` is signaled, a packet goes to `port`."""

    def __init__(self, sched):
        self.sched = sched
        self.port = None
        self.target = None
        self.packet = None
        self.ref_cnt = 0
        self.id = 0
        self.name = ""
        self.address = None

    def associate(self, port, target, packet):
        self.cancel()
        self.port, self.target, self.packet = port, target, packet
        port._wn_assoc = getattr(port, "_wn_assoc", [])
        port._wn_assoc.append(self)
        target._wn_packets = getattr(target, "_wn_packets", [])
        target._wn_packets.append(self)

    def fire(self):
        port, pkt = self.port, self.packet
        self.cancel()
        if port is not None:
            port._wn_queue = getattr(port, "_wn_queue", [])
            port._wn_queue.append(pkt)

    def poll(self):
        """Called while a thread waits on the port: a target that is signaled now queues the packet."""
        if self.target is not None and self.sched.signaled(self.target, None):
            self.sched.consume(self.target, None)
            self.fire()

    def cancel(self):
        if self.port is not None:
            try:
                self.port._wn_assoc.remove(self)
            except (AttributeError, ValueError):
                pass
        if self.target is not None:
            try:
                self.target._wn_packets.remove(self)
            except (AttributeError, ValueError):
                pass
        self.port = self.target = self.packet = None
