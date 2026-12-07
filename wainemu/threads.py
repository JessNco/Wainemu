"""Thread scheduling: run a waited-on thread when the wait happens.

Speakeasy runs a created thread only after the creating thread's run ends, and a wait on a thread
returns at once. Code that starts a worker and waits for its result then sees nothing happen. Here,
a wait (WaitForSingleObject(Ex), WaitForMultipleObjects with wait-all, or GetExitCodeThread) on a
thread whose run has not started takes that run out of the queue and calls its start routine as a
guest call on the waiting thread, then answers the wait. ExitThread inside such a call returns from
the call. This is cooperative, not preemptive: threads that are never waited on still run after
the creating thread ends, and the limitation entry `threads_deferred` counts them.
"""
from __future__ import annotations

import struct

from speakeasy.windows import common as wincommon
from speakeasy.windows import objman
from speakeasy.windows.guest_callbacks import GuestCall

WAIT_OBJECT_0 = 0
STILL_ACTIVE = 259
MAX_DEPTH = 8


def install(sess, table):
    emu = sess.emu
    sess.threads_run_on_wait = 0
    state = {"depth": 0}

    def queued_run(handle):
        obj = emu.get_handle_table().get(handle)
        if not isinstance(obj, objman.Thread):
            return obj, None
        for r in emu.run_queue:
            if getattr(r, "thread", None) is obj:
                return obj, r
        return obj, None

    def run_now(obj, run):
        emu.run_queue.remove(run)
        state["depth"] += 1
        sess.threads_run_on_wait += 1
        try:
            code = yield GuestCall(run.start_addr, tuple(run.args or (0,)))
        finally:
            state["depth"] -= 1
        obj.exit_code = code & 0xFFFFFFFF
        obj._wainemu_done = True

    def wait_single(name, func, argv):
        obj, run = queued_run(argv[0])
        if run is None or state["depth"] >= MAX_DEPTH:
            if isinstance(obj, objman.Thread) and getattr(obj, "_wainemu_done", False):
                return WAIT_OBJECT_0
            return func(argv)

        def gen():
            yield from run_now(obj, run)
            return WAIT_OBJECT_0
        return gen()

    def wait_multiple(name, func, argv):
        count, handles_ptr, wait_all = argv[0] & 0xFFFFFFFF, argv[1], argv[2] & 0xFFFFFFFF
        if not handles_ptr or not 0 < count <= 64 or state["depth"] >= MAX_DEPTH:
            return func(argv)
        handles = struct.unpack(f"<{count}Q", bytes(sess.se.mem_read(handles_ptr, 8 * count)))
        pending = [(h, *queued_run(h)) for h in handles]
        pending = [(h, o, r) for h, o, r in pending if r is not None]
        if not pending:
            return func(argv)

        def gen():
            for _h, o, r in (pending if wait_all else pending[:1]):
                yield from run_now(o, r)
            return WAIT_OBJECT_0 if wait_all else WAIT_OBJECT_0 + list(handles).index(pending[0][0])
        return gen()

    def exit_code(name, func, argv):
        obj, run = queued_run(argv[0])
        if run is None or state["depth"] >= MAX_DEPTH:
            if isinstance(obj, objman.Thread) and getattr(obj, "_wainemu_done", False) and argv[1]:
                sess.se.mem_write(argv[1], struct.pack("<I", obj.exit_code))
                return 1
            return func(argv)

        def gen():
            yield from run_now(obj, run)
            if argv[1]:
                sess.se.mem_write(argv[1], struct.pack("<I", obj.exit_code))
            return 1
        return gen()

    def exit_thread(name, func, argv):
        if state["depth"] == 0:
            return func(argv)
        # Inside a thread run on a wait: return from the guest call with the exit code.
        emu.reg_write("rax", argv[0] & 0xFFFFFFFF)
        emu.set_pc(wincommon.GUEST_CALLBACK_RETURN_ADDR)
        return argv[0] & 0xFFFFFFFF

    table.replace("kernel32", "WaitForSingleObject", wait_single)
    table.replace("kernel32", "WaitForSingleObjectEx", wait_single)
    table.replace("kernel32", "WaitForMultipleObjects", wait_multiple)
    table.replace("kernel32", "GetExitCodeThread", exit_code)
    table.replace("kernel32", "ExitThread", exit_thread)
