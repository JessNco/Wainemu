"""Sockets as Go (and any program using overlapped Winsock) uses them, answered from the network script.

The engine has blocking `connect`/`send`/`recv` and `getaddrinfo` (ANSI). Go's runtime and `net`
package use `GetAddrInfoW`, `WSASocketW` with `WSA_FLAG_OVERLAPPED`, `ConnectEx` (found through
`WSAIoctl(SIO_GET_EXTENSION_FUNCTION_POINTER)`), `WSASend`/`WSARecv` with an OVERLAPPED, an I/O
completion port, `SetFileCompletionNotificationModes`, `WSAGetOverlappedResult` and `CancelIoEx`.
This module gives them Windows' semantics over the scripted peer:

- an operation that can complete at once completes synchronously (and, unless the socket skips
  completion-port notification on success, also queues its completion packet);
- a receive with no data yet, on a connection where the peer still has something to say after
  the program's next send, is left pending; the send that releases the data completes it;
- with nothing more to come, a receive returns 0 bytes: the peer has closed the connection.

What the peer says: a `tcp` rule of the script (by address or by the name that resolved to it).
`replies_*` are available at connect, as before; with `"turns": true` reply i is released after
the program's i-th send (request/response protocols). A connection with no `tcp` rule whose first
bytes are an HTTP request is answered from the script's `http` rules (by the Host header), so
programs with their own HTTP client (Go's net/http) get the same replies as WinINet programs.
"""
from __future__ import annotations

import base64
import hashlib
import io
import ipaddress
import struct

SOCKET_ERROR = 0xFFFFFFFF
WSA_IO_PENDING = 997
WSAEINVAL = 10022
WSAENOTSOCK = 10038
SIO_GET_EXTENSION_FUNCTION_POINTER = 0xC8000006
STATUS_CANCELLED = 0xC0000120
AF_INET, AF_INET6, AF_UNSPEC = 2, 23, 0
EAI_NONAME = 11001

GUIDS = {
    "25a207b9-ddf3-4660-8ee9-76e58c74063e": "ConnectEx",
    "b5367df1-cbac-11cf-95ca-00805f48a192": "AcceptEx",
    "b5367df2-cbac-11cf-95ca-00805f48a192": "GetAcceptExSockaddrs",
    "b5367df0-cbac-11cf-95ca-00805f48a192": "TransmitFile",
    "7fda2e11-8630-436f-a031-f536a6eec157": "DisconnectEx",
    "f689d7c8-6f1f-436b-8a53-e54fe351c322": "WSARecvMsg",
}
REASONS = {200: "OK", 101: "Switching Protocols", 204: "No Content", 301: "Moved Permanently", 302: "Found",
           400: "Bad Request", 401: "Unauthorized", 403: "Forbidden", 404: "Not Found", 500: "Internal Server Error",
           502: "Bad Gateway", 503: "Service Unavailable"}


def _guid(b: bytes) -> str:
    a, b2, c = struct.unpack("<IHH", b[:8])
    d = b[8:].hex()
    return f"{a:08x}-{b2:04x}-{c:04x}-{d[:4]}-{d[4:]}"


def install(sess, table):
    emu, se = sess.emu, sess.se
    sch = sess.sched
    sess.ws_messages = []

    def k_ws2():
        for n, m in (getattr(emu.api, "mods", {}) or {}).items():
            if "ws2_32" in str(n).lower():
                return m
        return None

    def netman():
        return emu.get_network_manager()

    def rd(a, n):
        return bytes(se.mem_read(a, n))

    def wq(a, v):
        if a:
            se.mem_write(a, struct.pack("<Q", v & 0xFFFFFFFFFFFFFFFF))

    def wd(a, v):
        if a:
            se.mem_write(a, struct.pack("<I", v & 0xFFFFFFFF))

    def sock_of(h):
        return netman().get_socket(h)

    def st(sock):
        s = getattr(sock, "_wn", None)
        if s is None:
            s = sock._wn = {"turns": None, "http": False, "sent": bytearray(), "pending": None, "rule": None,
                            "http_done": False, "eof": False}
        return s

    # ------------------------------------------------------------------ data the peer makes available
    def available(sock) -> int:
        cp = sock.curr_packet
        return len(cp.getbuffer()) - cp.tell()

    def release(sock, data: bytes):
        cp = sock.curr_packet
        rest = cp.read()
        sock.curr_packet = io.BytesIO(rest + data)
        complete_pending(sock)

    def more_may_come(sock) -> bool:
        s = st(sock)
        if s.get("ws") is not None:
            return s["ws"]["state"] != "closed"
        if s["turns"]:
            return True
        if s["http"] and not s["http_done"]:
            return True
        return False

    def complete(sock, ov, nbytes, status=0):
        """Write an OVERLAPPED's result and queue the completion packet to the socket's port."""
        if ov:
            wq(ov, status)
            wq(ov + 8, nbytes)
        assoc = sch.iocp_assoc.get(sock.fd)
        if assoc is not None and ov:
            port, key = assoc
            port._wn_queue.append((nbytes, key, ov, status))

    def sync_done(sock, ov, nbytes):
        if ov:
            wq(ov, 0)
            wq(ov + 8, nbytes)
        if sock.fd not in sch.skip_on_success:
            complete(sock, ov, nbytes)

    def gather(bufs, n):
        data = b""
        for i in range(min(n, 64)):
            ln, ptr = struct.unpack("<I4xQ", rd(bufs + 16 * i, 16))
            if ln and ptr:
                data += rd(ptr, min(ln, 16 << 20))
        return data

    def scatter(sock, bufs, n, peek=False):
        total = 0
        for i in range(min(n, 64)):
            ln, ptr = struct.unpack("<I4xQ", rd(bufs + 16 * i, 16))
            if not ln or not ptr:
                continue
            data = netman().recv(sock, ln, peek)
            if not data:
                break
            se.mem_write(ptr, data)
            total += len(data)
            if len(data) < ln:
                break
        return total

    def complete_pending(sock):
        s = st(sock)
        op = s["pending"]
        if op is None or not available(sock):
            return
        s["pending"] = None
        bufs, n, precv, ov = op
        got = scatter(sock, bufs, n)
        complete(sock, ov, got)

    # ------------------------------------------------------------------ what the program sends
    def on_connect(sock):
        """After the engine's connect (which applied the script's tcp rule): note how the peer answers."""
        s = st(sock)
        rule = getattr(sock, "_wn_rule", None)
        s["rule"] = rule
        if rule is not None and rule.get("websocket"):
            ws = rule["websocket"]
            s["ws"] = {"state": "handshake", "msgs": [m.encode("utf-8") for m in ws.get("messages_text", [])],
                       "mode": ws.get("mode", "turns"), "inbuf": bytearray(), "status": int(ws.get("status", 101))}
            sock.curr_packet = io.BytesIO(b"")
        elif rule is not None and rule.get("turns"):
            s["turns"] = list(rule.get("_replies", []))
            sock.curr_packet = io.BytesIO(b"")
        elif rule is None:
            s["http"] = True

    def ws_frame(payload: bytes, opcode=1) -> bytes:
        n = len(payload)
        if n < 126:
            hdr = struct.pack("BB", 0x80 | opcode, n)
        elif n < 65536:
            hdr = struct.pack(">BBH", 0x80 | opcode, 126, n)
        else:
            hdr = struct.pack(">BBQ", 0x80 | opcode, 127, n)
        return hdr + payload

    def ws_release_next(sock, w):
        if w["msgs"]:
            release(sock, ws_frame(w["msgs"].pop(0)))

    def ws_on_send(sock, w, data):
        if w["state"] == "handshake":
            w["inbuf"] += data
            head, sep, _ = bytes(w["inbuf"]).partition(b"\r\n\r\n")
            if not sep:
                return
            w["inbuf"] = bytearray()
            hdrs = {}
            for ln in head.decode("latin-1").split("\r\n")[1:]:
                k, _, v = ln.partition(":")
                hdrs[k.strip().lower()] = v.strip()
            key = hdrs.get("sec-websocket-key", "")
            accept = base64.b64encode(hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest())
            status = w["status"]
            if status != 101:
                release(sock, f"HTTP/1.1 {status} {REASONS.get(status, 'OK')}\r\nContent-Length: 0\r\n\r\n".encode())
                w["state"] = "closed"
                return
            w["state"] = "open"
            release(sock, b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                          b"Sec-WebSocket-Accept: " + accept + b"\r\n\r\n")
            if w["mode"] == "after_handshake":
                while w["msgs"]:
                    ws_release_next(sock, w)
            return
        # Client frames are masked: unmask them so the output (and marker matching) sees the payload.
        w["inbuf"] += data
        while True:
            b = bytes(w["inbuf"])
            if len(b) < 2:
                return
            op, ln, i = b[0] & 0x0F, b[1] & 0x7F, 2
            if ln == 126:
                if len(b) < 4:
                    return
                ln, i = struct.unpack(">H", b[2:4])[0], 4
            elif ln == 127:
                if len(b) < 10:
                    return
                ln, i = struct.unpack(">Q", b[2:10])[0], 10
            mask = b""
            if b[1] & 0x80:
                mask, i = b[i:i + 4], i + 4
            if len(b) < i + ln:
                return
            payload = b[i:i + ln]
            if mask:
                payload = bytes(c ^ mask[k % 4] for k, c in enumerate(payload))
            del w["inbuf"][:i + ln]
            sess.ws_messages.append({"host": sock.connected_host, "port": sock.connected_port, "opcode": op,
                                     "payload": payload})
            if op == 8:                                   # close
                w["state"] = "closed"
                release(sock, ws_frame(payload[:2], 8))
                return
            if op in (1, 2) and w["mode"] == "turns":
                ws_release_next(sock, w)

    def on_send(sock, data: bytes):
        netman().send(sock, data)
        s = st(sock)
        if s.get("ws") is not None:
            ws_on_send(sock, s["ws"], data)
            return
        if s["turns"]:
            release(sock, s["turns"].pop(0))
            if not s["turns"]:
                s["turns"] = None
            return
        if s["http"] and not s["http_done"]:
            s["sent"] += data
            buf = bytes(s["sent"])
            if not buf[:16].split(b" ")[0].isalpha() or not buf[:1].isupper():
                s["http"] = False
                sess.limit("network_unscripted", "a socket connection matched no rule of the network script; it gets no data")
                return
            head, sep, body = buf.partition(b"\r\n\r\n")
            if not sep:
                return
            lines = head.decode("latin-1").split("\r\n")
            method, _, rest = lines[0].partition(" ")
            path = rest.rsplit(" ", 1)[0] if " " in rest else rest
            hdrs = {}
            for ln in lines[1:]:
                k, _, v = ln.partition(":")
                hdrs[k.strip().lower()] = v.strip()
            need = int(hdrs.get("content-length", "0") or 0)
            if len(body) < need:
                return
            s["http_done"] = True
            host = hdrs.get("host", sock.connected_host).rsplit(":", 1)[0] if hdrs.get("host") else sock.connected_host
            idx, status, headers, rbody = sess.net.http_reply(method.upper(), host, sock.connected_port, path)
            sess.http_log.append({"method": method.upper(), "host": host, "port": sock.connected_port, "path": path,
                                  "rule": idx, "status": status, "reply": rbody, "via": "socket"})
            if idx is None:
                sess.limit("network_unscripted", "an HTTP request matched no rule of the network script; it got 404")
            out = [f"HTTP/1.1 {status} {REASONS.get(status, 'OK')}"]
            hd = {k.lower(): v for k, v in headers.items()}
            out += [f"{k}: {v}" for k, v in headers.items()]
            if "content-length" not in hd and status != 101:
                out.append(f"Content-Length: {len(rbody)}")
            if "connection" not in hd and status != 101:
                out.append("Connection: close")
            release(sock, ("\r\n".join(out) + "\r\n\r\n").encode("latin-1") + rbody)

    # ------------------------------------------------------------------ name resolution
    def get_addr_info_w(name, func, argv):
        pnode, pservice, phints, ppres = argv[:4]
        host = emu.read_mem_string(pnode, 2) if pnode else ""
        service = emu.read_mem_string(pservice, 2) if pservice else ""
        fam, socktype, proto, flags = AF_UNSPEC, 0, 0, 0
        if phints:
            flags, fam, socktype, proto = struct.unpack("<iiii", rd(phints, 16))
        port = int(service) if service.isdigit() else {"http": 80, "https": 443}.get(service.lower(), 0)
        try:
            ip = ipaddress.ip_address(host) if host else None
        except ValueError:
            ip = None
        if ip is None:
            if not host:
                addr = "127.0.0.1"
            else:
                addr = netman().name_lookup(host)
                if not addr:
                    wq(ppres, 0)
                    return EAI_NONAME
            ip = ipaddress.ip_address(addr)
        if ip.version == 6 or fam == AF_INET6:
            # The emulated machine has IPv4 only.
            wq(ppres, 0)
            return EAI_NONAME
        sa = struct.pack("<HH4s8x", AF_INET, socket_htons(port), ip.packed)
        canon = (host + "\0").encode("utf-16-le") if (flags & 2) and host else b""   # AI_CANONNAME
        size = 48 + 16 + len(canon)
        blk = emu.mem_map(size, tag="api.struct.addrinfow")
        cptr = blk + 64 if canon else 0
        se.mem_write(blk, struct.pack("<iiiiQQQQ", 0, AF_INET, socktype or 1, proto or 6, 16, cptr, blk + 48, 0))
        se.mem_write(blk + 48, sa)
        if canon:
            se.mem_write(blk + 64, canon)
        wq(ppres, blk)
        return 0

    def socket_htons(v):
        return ((v & 0xFF) << 8) | ((v >> 8) & 0xFF)

    table.replace("ws2_32", "GetAddrInfoW", get_addr_info_w, argc=4)
    table.replace("ws2_32", "FreeAddrInfoW", lambda n, f, a: 0, argc=1)

    # ------------------------------------------------------------------ extension functions
    def wsa_ioctl(name, func, argv):
        s, code, inb, inlen, outb, outlen, pret = argv[:7]
        if (code & 0xFFFFFFFF) == SIO_GET_EXTENSION_FUNCTION_POINTER and inb and (inlen & 0xFFFFFFFF) >= 16:
            fn = GUIDS.get(_guid(rd(inb, 16)))
            if fn is None or (outlen & 0xFFFFFFFF) < 8:
                emu.set_last_error(WSAEINVAL)
                return SOCKET_ERROR
            addr = emu.get_proc("mswsock", fn)
            wq(outb, addr)
            wd(pret, 8)
            return 0
        return func(argv) if func else 0
    table.replace("ws2_32", "WSAIoctl", wsa_ioctl, argc=9)

    def parse_sockaddr(p, ln):
        fam = struct.unpack("<H", rd(p, 2))[0]
        if fam == AF_INET:
            port, a = struct.unpack(">H4s", rd(p + 2, 6))
            return str(ipaddress.ip_address(a)), port
        if fam == AF_INET6:
            port = struct.unpack(">H", rd(p + 2, 2))[0]
            a = ipaddress.ip_address(rd(p + 8, 16))
            return str(a.ipv4_mapped or a), port
        return None, 0

    def connect_ex(name, func, argv):
        s, pname, namelen, sbuf, slen, psent, ov = argv[:7]
        sock = sock_of(s)
        if sock is None:
            emu.set_last_error(WSAENOTSOCK)
            return 0
        host, port = parse_sockaddr(pname, namelen)
        netman().connect(sock, host, port)
        on_connect(sock)
        sent = 0
        if sbuf and slen & 0xFFFFFFFF:
            data = rd(sbuf, slen & 0xFFFFFFFF)
            on_send(sock, data)
            sent = len(data)
        wd(psent, sent)
        sync_done(sock, ov, sent)
        return 1
    table.replace("mswsock", "ConnectEx", connect_ex, argc=7)

    def connect_post(name, argv, ret):
        sock = sock_of(argv[0])
        if sock is not None:
            on_connect(sock)
        return None
    table.post("ws2_32", "connect", connect_post)
    table.post("ws2_32", "WSAConnect", connect_post)

    def send_post(name, argv, ret):
        sock = sock_of(argv[0])
        if sock is None:
            return None
        s = st(sock)
        if s["turns"] or (s["http"] and not s["http_done"]):
            n = argv[2] & 0xFFFFFFFF
            data = rd(argv[1], n) if argv[1] and n else b""
            # The engine already recorded the data; release the peer's answer only.
            s_send = netman().send
            netman().send = lambda *a, **k: None
            try:
                on_send(sock, data)
            finally:
                netman().send = s_send
        return None
    table.post("ws2_32", "send", send_post)

    def wsa_send(name, func, argv):
        s, bufs, n, psent, flags, ov, croutine = argv[:7]
        sock = sock_of(s)
        if sock is None:
            emu.set_last_error(WSAENOTSOCK)
            return SOCKET_ERROR
        data = gather(bufs, n & 0xFFFFFFFF)
        on_send(sock, data)
        wd(psent, len(data))
        sync_done(sock, ov, len(data))
        return 0
    table.replace("ws2_32", "WSASend", wsa_send, argc=7)

    def wsa_recv(name, func, argv):
        s, bufs, n, precv, pflags, ov, croutine = argv[:7]
        sock = sock_of(s)
        if sock is None:
            emu.set_last_error(WSAENOTSOCK)
            return SOCKET_ERROR
        n &= 0xFFFFFFFF
        if available(sock):
            got = scatter(sock, bufs, n)
            wd(precv, got)
            if pflags:
                wd(pflags, 0)
            sync_done(sock, ov, got)
            return 0
        if ov and more_may_come(sock):
            st(sock)["pending"] = (bufs, n, precv, ov)
            wq(ov, 0x103)          # STATUS_PENDING
            emu.set_last_error(WSA_IO_PENDING)
            return SOCKET_ERROR
        # Nothing more will come: the peer has closed the connection.
        wd(precv, 0)
        if pflags:
            wd(pflags, 0)
        sync_done(sock, ov, 0)
        return 0
    table.replace("ws2_32", "WSARecv", wsa_recv, argc=7)

    def wsa_get_ov_result(name, func, argv):
        s, ov, pbytes, wait, pflags = argv[:5]
        status, nbytes = struct.unpack("<QQ", rd(ov, 16))
        wd(pbytes, nbytes)
        if pflags:
            wd(pflags, 0)
        if status == 0x103:
            emu.set_last_error(996)            # WSA_IO_INCOMPLETE
            return 0
        if status:
            emu.set_last_error(995 if status == STATUS_CANCELLED else 10054)   # aborted / reset
            return 0
        return 1
    table.replace("ws2_32", "WSAGetOverlappedResult", wsa_get_ov_result, argc=5)

    def cancel_io_ex(name, func, argv):
        h, ov = argv[0], argv[1]
        sock = sock_of(h)
        if sock is not None:
            s = st(sock)
            op = s["pending"]
            if op is not None and (not ov or op[3] == ov):
                s["pending"] = None
                complete(sock, op[3], 0, STATUS_CANCELLED)
                return 1
        emu.set_last_error(1168)               # ERROR_NOT_FOUND
        return 0
    table.replace("kernel32", "CancelIoEx", cancel_io_ex, argc=2)
    table.replace("kernel32", "CancelIo", lambda n, f, a: 1, argc=1)

    def close_post(name, argv):
        sch.iocp_assoc.pop(argv[0], None)
        sch.skip_on_success.discard(argv[0])
    table.pre("ws2_32", "closesocket", close_post)
