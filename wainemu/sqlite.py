"""SQLite for programs that load `winsqlite3.dll` (Windows' own copy) or `sqlite3.dll`.

Stealers read browser databases (Login Data, Cookies, Web Data) with SQLite. The engine has no
such module: every call was stubbed and the open failed. Here the read side of the C API is
answered from the emulated file's bytes with Python's own sqlite3 module, read-only: open,
prepare, step, reset, finalize, close, column accessors, errmsg/errcode, exec without a callback.
Anything else (binding parameters, writing, callbacks) is answered with an error and listed as a
limitation. A statement's rows are read when it is prepared, so stepping is deterministic.

Each database opened and each statement run is recorded (`untrusted.sqlite`); a database whose
bytes are a planted file's (opened in place or as a copy) counts as a read of that file.
"""
from __future__ import annotations

import hashlib
import sqlite3
import struct

SQLITE_OK, SQLITE_ERROR, SQLITE_CANTOPEN, SQLITE_MISUSE = 0, 1, 14, 21
SQLITE_ROW, SQLITE_DONE, SQLITE_READONLY = 100, 101, 8
TYPE = {int: 1, float: 2, str: 3, bytes: 4, type(None): 5}
LOG_CAP = 200


def install(sess, table):
    emu, se = sess.emu, sess.se
    sess.sqlite_log = []
    sess.sqlite_reads = []
    work = sess.out / "sqlite"
    dbs, stmts = {}, {}
    planted = {}

    def planted_by_hash():
        if not planted:
            from . import profile as profmod
            for pf in profmod.planted_files(sess.prof):
                planted[hashlib.sha256(pf["content"]).hexdigest()] = pf["path"]
        return planted

    def handle():
        return emu.mem_map(16, tag="api.sqlite3.handle")

    def wq(a, v):
        if a:
            se.mem_write(a, struct.pack("<Q", v & 0xFFFFFFFFFFFFFFFF))

    def cstr(ptr, n=-1, wide=False):
        if not ptr:
            return ""
        if wide:
            return emu.read_mem_string(ptr, 2)
        if n is not None and n >= 0 and n < (1 << 31):
            return bytes(se.mem_read(ptr, n)).split(b"\0")[0].decode("utf-8", "replace")
        return bytes(emu.read_mem_string(ptr, 1).encode("latin-1")).decode("utf-8", "replace")

    def guest_bytes(data: bytes) -> int:
        p = emu.mem_map(max(len(data) + 1, 16), tag="api.sqlite3.value")
        se.mem_write(p, data + b"\0")
        return p

    def file_bytes(path):
        from speakeasy.windows.fileman import File
        fm = emu.get_file_manager()
        f = fm.get_file_from_path(path)
        if f is not None:
            return f.get_buffer().getvalue()
        conf = fm.get_emu_file(path)
        if conf is None or getattr(conf, "mode", "") != "full_path":
            return None
        return File(fm.get_full_path(path), config=conf).get_buffer().getvalue()

    def limit(what):
        sess.limit("sqlite_unsupported", "a SQLite call the read-only SQLite layer does not provide failed",
                   untrusted=what)

    # ------------------------------------------------------------------ open and close
    def do_open(path, ppdb):
        h = handle()
        wq(ppdb, h)
        rec = {"path": path, "statements": []}
        if len(sess.sqlite_log) < LOG_CAP:
            sess.sqlite_log.append(rec)
        data = file_bytes(path) if path else None
        if not data:
            dbs[h] = {"con": None, "err": "unable to open database file", "rec": rec}
            rec["error"] = "cannot open"
            return SQLITE_CANTOPEN
        work.mkdir(exist_ok=True)
        digest = hashlib.sha256(data).hexdigest()
        host = work / f"{digest[:16]}.db"
        if not host.exists():
            host.write_bytes(data)
        try:
            con = sqlite3.connect(f"file:{host}?mode=ro&immutable=1", uri=True)
            con.execute("SELECT count(*) FROM sqlite_master").fetchall()
        except sqlite3.Error as e:
            dbs[h] = {"con": None, "err": str(e), "rec": rec}
            rec["error"] = "not a database"
            return 26                                    # SQLITE_NOTADB
        dbs[h] = {"con": con, "err": "not an error", "rec": rec}
        sess.sqlite_reads.append(path)
        src = planted_by_hash().get(digest)
        if src and src.lower() != path.lower():
            sess.sqlite_reads.append(src)                 # a copy of a planted database
            rec["copy_of_planted"] = src
        return SQLITE_OK

    def open_v2(name, func, argv):
        return do_open(cstr(argv[0]), argv[1])

    def open16(name, func, argv):
        return do_open(cstr(argv[0], wide=True), argv[1])

    def close(name, func, argv):
        db = dbs.pop(argv[0], None)
        if db and db["con"] is not None:
            db["con"].close()
        return SQLITE_OK

    # ------------------------------------------------------------------ statements
    def prepare(wide, argi):
        def cb(name, func, argv):
            dbh, sqlp, n = argv[0], argv[1], argv[2]
            n = n if n < (1 << 63) else -1
            ppstmt, pztail = argv[argi], argv[argi + 1]
            db = dbs.get(dbh)
            wq(ppstmt, 0)
            if db is None:
                return SQLITE_MISUSE
            sql = cstr(sqlp, n if not wide else -1, wide)
            if pztail:
                wq(pztail, sqlp + (len(sql.encode("utf-16-le" if wide else "utf-8"))))
            if db["con"] is None:
                return SQLITE_ERROR
            rec = {"sql": sql[:400]}
            if len(db["rec"]["statements"]) < 50:
                db["rec"]["statements"].append(rec)
            s = sql.strip().lower()
            if not (s.startswith("select") or s.startswith("pragma") or s.startswith("with")):
                db["err"] = "attempt to write a readonly database"
                rec["error"] = "not read-only"
                limit("write statement")
                return SQLITE_READONLY
            try:
                cur = db["con"].execute(sql)
                rows = cur.fetchall()
                cols = [d[0] for d in (cur.description or [])]
            except sqlite3.Error as e:
                db["err"] = str(e)
                rec["error"] = str(e)[:200]
                return SQLITE_ERROR
            rec["rows"] = len(rows)
            st = handle()
            stmts[st] = {"rows": rows, "cols": cols, "i": -1, "cache": {}, "db": db}
            wq(ppstmt, st)
            return SQLITE_OK
        return cb

    def step(name, func, argv):
        st = stmts.get(argv[0])
        if st is None:
            return SQLITE_MISUSE
        st["i"] += 1
        st["cache"] = {}
        return SQLITE_ROW if st["i"] < len(st["rows"]) else SQLITE_DONE

    def reset(name, func, argv):
        st = stmts.get(argv[0])
        if st is not None:
            st["i"] = -1
        return SQLITE_OK

    def finalize(name, func, argv):
        stmts.pop(argv[0], None)
        return SQLITE_OK

    def value(argv):
        st = stmts.get(argv[0])
        col = argv[1] & 0xFFFFFFFF
        if st is None or not 0 <= st["i"] < len(st["rows"]) or col >= len(st["cols"]):
            return st, col, None
        return st, col, st["rows"][st["i"]][col]

    def as_bytes(v, wide=False):
        if v is None:
            return None
        if isinstance(v, bytes):
            return v
        return str(v).encode("utf-16-le" if wide else "utf-8")

    def column_ptr(wide):
        def cb(name, func, argv):
            st, col, v = value(argv)
            b = as_bytes(v, wide)
            if b is None:
                return 0
            key = (col, wide)
            if key not in st["cache"]:
                st["cache"][key] = guest_bytes(b + (b"\0" if wide else b""))
            return st["cache"][key]
        return cb

    def column_bytes(wide):
        def cb(name, func, argv):
            _st, _col, v = value(argv)
            b = as_bytes(v, wide)
            return len(b) if b is not None else 0
        return cb

    def column_int(name, func, argv):
        _st, _col, v = value(argv)
        try:
            return int(v or 0) & 0xFFFFFFFFFFFFFFFF
        except (TypeError, ValueError):
            return 0

    def column_type(name, func, argv):
        _st, _col, v = value(argv)
        return TYPE.get(type(v), 5)

    def column_count(name, func, argv):
        st = stmts.get(argv[0])
        return len(st["cols"]) if st else 0

    def column_name(name, func, argv):
        st = stmts.get(argv[0])
        col = argv[1] & 0xFFFFFFFF
        if st is None or col >= len(st["cols"]):
            return 0
        key = ("name", col)
        if key not in st["cache"]:
            st["cache"][key] = guest_bytes(st["cols"][col].encode())
        return st["cache"][key]

    errmsgs = {}

    def errmsg(name, func, argv):
        db = dbs.get(argv[0])
        msg = (db["err"] if db else "bad parameter or other API misuse").encode()
        if msg not in errmsgs:
            errmsgs[msg] = guest_bytes(msg)
        return errmsgs[msg]

    def errcode(name, func, argv):
        db = dbs.get(argv[0])
        return SQLITE_OK if db and db["err"] == "not an error" else SQLITE_ERROR

    def exec_(name, func, argv):
        if argv[2]:
            limit("sqlite3_exec with a callback")
            return SQLITE_ERROR
        return SQLITE_OK

    def unsupported(api):
        def cb(name, func, argv):
            limit(api)
            return SQLITE_ERROR
        return cb

    for mod in ("winsqlite3", "sqlite3"):
        table.replace(mod, "sqlite3_open", open_v2, argc=2)
        table.replace(mod, "sqlite3_open_v2", open_v2, argc=4)
        table.replace(mod, "sqlite3_open16", open16, argc=2)
        table.replace(mod, "sqlite3_close", close, argc=1)
        table.replace(mod, "sqlite3_close_v2", close, argc=1)
        table.replace(mod, "sqlite3_prepare", prepare(False, 3), argc=5)
        table.replace(mod, "sqlite3_prepare_v2", prepare(False, 3), argc=5)
        table.replace(mod, "sqlite3_prepare_v3", prepare(False, 4), argc=6)
        table.replace(mod, "sqlite3_prepare16_v2", prepare(True, 3), argc=5)
        table.replace(mod, "sqlite3_step", step, argc=1)
        table.replace(mod, "sqlite3_reset", reset, argc=1)
        table.replace(mod, "sqlite3_finalize", finalize, argc=1)
        table.replace(mod, "sqlite3_column_text", column_ptr(False), argc=2)
        table.replace(mod, "sqlite3_column_blob", column_ptr(False), argc=2)
        table.replace(mod, "sqlite3_column_text16", column_ptr(True), argc=2)
        table.replace(mod, "sqlite3_column_bytes", column_bytes(False), argc=2)
        table.replace(mod, "sqlite3_column_bytes16", column_bytes(True), argc=2)
        table.replace(mod, "sqlite3_column_int", column_int, argc=2)
        table.replace(mod, "sqlite3_column_int64", column_int, argc=2)
        table.replace(mod, "sqlite3_column_type", column_type, argc=2)
        table.replace(mod, "sqlite3_column_count", column_count, argc=1)
        table.replace(mod, "sqlite3_column_name", column_name, argc=2)
        table.replace(mod, "sqlite3_errmsg", errmsg, argc=1)
        table.replace(mod, "sqlite3_errcode", errcode, argc=1)
        table.replace(mod, "sqlite3_exec", exec_, argc=5)
        table.replace(mod, "sqlite3_free", lambda n, f, a: 0, argc=1)
        for api, argc in (("sqlite3_bind_text", 5), ("sqlite3_bind_int", 3), ("sqlite3_bind_int64", 3),
                          ("sqlite3_bind_blob", 5), ("sqlite3_column_double", 2)):
            table.replace(mod, api, unsupported(api), argc=argc)
