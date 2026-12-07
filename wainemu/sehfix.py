"""C++ exceptions looping in RtlUnwindEx (engine issue 12).

On Windows, when RtlUnwindEx reaches the target frame it calls that frame's language handler with
EXCEPTION_TARGET_UNWIND, then restores the CONTEXT record it handed to the handler, at the
DISPATCHER_CONTEXT's TargetIp, with the return value in RAX. A handler may edit both: libgcc's SEH
personality (mingw-w64 C++ throw/catch) stores the selector in RDX and the landing pad in TargetIp.
Speakeasy 2.1.0 resumes from its own copy of the frame's context at the original target IP, so the
handler's edits are lost, the landing pad is never reached, and _Unwind_Resume unwinds again,
forever. This replacement of `seh64.unwind_to` reads back what the target frame's handler left.
Everything else is Speakeasy's own algorithm.
"""
from __future__ import annotations

import struct

from speakeasy.windows import guest_callbacks, seh, seh64, unwind
from speakeasy.windows.guest_callbacks import GuestCall

TARGET_IP_OFFSET = 4 * 8          # DISPATCHER_CONTEXT: ControlPc, ImageBase, FunctionEntry, EstablisherFrame, TargetIp
_installed = False


def unwind_to(emu, ctx, target_frame, target_ip, record, return_value):
    fields = seh.read_record(emu, record) if record else seh.exception_record(emu, seh64.STATUS_UNWIND, 0, ctx.Rip)
    fields.ExceptionFlags |= seh64.EXCEPTION_UNWINDING if target_frame else seh64.UNWINDING
    record = guest_callbacks.alloca(emu, fields.get_bytes())
    unwound = guest_callbacks.alloca(emu, ctx.get_bytes())
    dispatcher_context = guest_callbacks.alloca(emu, bytes(seh64.DISPATCHER_CONTEXT.size))

    for frame_ctx, fn, info in seh64.walk_frames(emu, ctx, unwind.UNW_FLAG_UHANDLER):
        is_target = info.establisher_frame == target_frame
        if info.handler:
            if is_target:
                fields.ExceptionFlags |= seh64.EXCEPTION_TARGET_UNWIND
                emu.mem_write(record, fields.get_bytes())
            emu.mem_write(unwound, frame_ctx.get_bytes())
            emu.mem_write(dispatcher_context, seh64._dispatcher_context(fn, frame_ctx, info, unwound, target_ip))
            yield GuestCall(info.handler, (record, info.establisher_frame, unwound, dispatcher_context))
            if is_target:
                # Restore what the target frame's handler left, as Windows does.
                frame_ctx = seh64.read_context(emu, unwound)
                target_ip = struct.unpack("<Q", bytes(emu.mem_read(dispatcher_context + TARGET_IP_OFFSET, 8)))[0]
        if is_target:
            frame_ctx.Rip, frame_ctx.Rax = target_ip, return_value
            return seh64.resume_at(emu, frame_ctx)
    raise seh64.UnhandledException(seh64.STATUS_INVALID_UNWIND_TARGET, target_ip)


def install():
    global _installed
    if not _installed:
        seh64.unwind_to = unwind_to
        _installed = True
