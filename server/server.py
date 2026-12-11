"""Serve VTFS directories and file contents from SQLite."""

import argparse
import errno
import logging
import sqlite3
import struct
import uuid
from contextlib import closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


ROOT = 1000
BODY_LIMIT = 65536
RECORD = struct.Struct("<QQH")  # inode, file size, UTF-8 name length
IO_CHUNK = 32768
META = struct.Struct("<QQIIII")  # ino, size, mode, uid, gid, nlink
METADATA = """SELECT i.ino, length(i.data), i.mode, i.uid, i.gid,
    CASE WHEN i.kind='dir' THEN 2 + (SELECT count(*) FROM entries c JOIN inodes d
        ON d.ino=c.ino WHERE c.parent=i.ino AND d.kind='dir')
    ELSE (SELECT count(*) FROM entries e WHERE e.ino=i.ino) END
    FROM inodes i WHERE i.ino=?"""


def collect_unlinked(conn, ino):
    conn.execute("""DELETE FROM inodes WHERE ino=? AND ino!=?
        AND NOT EXISTS (SELECT 1 FROM entries WHERE ino=?)
        AND NOT EXISTS (SELECT 1 FROM handles WHERE ino=?)""", (ino, ROOT, ino, ino))


def entry_name(raw):
    if not 1 <= len(raw) <= 255 or b"/" in raw or b"\0" in raw or raw in (b".", b".."):
        raise ValueError("Invalid directory entry name")
    return raw.decode("utf-8")


def rename_entry(conn, parent, payload):
    header = struct.Struct("<QQQIH")
    if len(payload) < header.size:
        raise ValueError
    dest, source, expected, flags, split = header.unpack_from(payload)
    if flags not in (0, 1):
        raise ValueError
    names = payload[header.size:]
    old, new = entry_name(names[:split]), entry_name(names[split:])
    query = "SELECT ino,kind FROM entries JOIN inodes USING(ino) WHERE parent=? AND name=?"
    src = conn.execute(query, (parent, old)).fetchone()
    if src is None or src[0] != source:
        raise FileNotFoundError
    dest_kind = conn.execute("SELECT kind FROM inodes WHERE ino=?", (dest,)).fetchone()
    if dest_kind is None:
        raise FileNotFoundError
    if dest_kind[0] != "dir":
        raise NotADirectoryError
    target = conn.execute(query, (dest, new)).fetchone()
    if flags == 1 and target:
        raise FileExistsError
    if (target[0] if target else 0) != expected:
        raise FileNotFoundError
    if target and target[0] == source:
        return b""
    if src[1] == "dir" and conn.execute("""
        WITH RECURSIVE ancestors(ino) AS (
            SELECT ? UNION SELECT e.parent FROM entries e JOIN ancestors a ON e.ino=a.ino
        ) SELECT 1 FROM ancestors WHERE ino=?
    """, (dest, source)).fetchone():
        raise ValueError("Cannot move a directory into itself")
    if target:
        if target[1] == "dir":
            if src[1] != "dir":
                raise IsADirectoryError
            if conn.execute("SELECT 1 FROM entries WHERE parent=? LIMIT 1", (expected,)).fetchone():
                raise OSError(errno.ENOTEMPTY, "directory not empty")
        elif src[1] == "dir":
            raise NotADirectoryError
        conn.execute("DELETE FROM entries WHERE parent=? AND name=?", (dest, new))
        collect_unlinked(conn, expected)
    conn.execute("UPDATE entries SET parent=?, name=? WHERE parent=? AND name=?",
                 (dest, new, parent, old))
    return b""


def namespace(db, parent, op, payload):
    with closing(sqlite3.connect(db)) as conn, conn:
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("BEGIN" if op in ("stat", "lookup", "list") else "BEGIN IMMEDIATE")
        if op in ("open", "close"):
            if op == "open":
                if payload or not conn.execute(
                    "SELECT 1 FROM inodes WHERE ino=? AND kind='file'", (parent,)
                ).fetchone():
                    raise FileNotFoundError
                token = uuid.uuid4().bytes
                conn.execute("INSERT INTO handles VALUES (?,?)", (token, parent))
                return token
            if len(payload) != 16:
                raise ValueError
            conn.execute("DELETE FROM handles WHERE token=? AND ino=?", (payload, parent))
            collect_unlinked(conn, parent)
            return b""

        row = conn.execute("SELECT kind FROM inodes WHERE ino=?", (parent,)).fetchone()
        if row is None:
            raise FileNotFoundError
        if row[0] != "dir":
            raise NotADirectoryError
        if op == "rename":
            return rename_entry(conn, parent, payload)
        if op == "stat":
            if payload:
                raise ValueError
            return META.pack(*conn.execute(METADATA, (parent,)).fetchone())
        if op == "list":
            if len(payload) != 8:
                raise ValueError
            cursor, = struct.unpack("<Q", payload)
            result = bytearray()
            for idx, name, ino, kind in conn.execute("""
                SELECT e.rowid,e.name,i.ino,i.kind FROM entries e JOIN inodes i USING(ino)
                WHERE e.parent=? AND e.rowid>? ORDER BY e.rowid LIMIT 64
            """, (parent, cursor)):
                raw = name.encode("utf-8")
                result.extend(struct.pack("<QQBH", idx, ino, {"file": 0, "dir": 1, "symlink": 2}[kind], len(raw)))
                result.extend(raw)
            return result
        target_path = b""
        if op in ("create", "mkdir", "symlink"):
            if len(payload) < 13:
                raise ValueError
            mode, uid, gid = struct.unpack_from("<III", payload)
            payload = payload[12:]
            if op == "symlink":
                payload, target_path = payload.split(b"\0", 1)
                if not 1 <= len(target_path) < 4096 or b"\0" in target_path:
                    raise ValueError
        elif op in ("link", "unlink", "rmdir"):
            if len(payload) < 9:
                raise ValueError
            expected, = struct.unpack_from("<Q", payload)
            payload = payload[8:]
        name = entry_name(payload)
        row = conn.execute("SELECT ino FROM entries WHERE parent=? AND name=?",
                           (parent, name)).fetchone()
        if op == "link":
            if row:
                raise FileExistsError
            source = conn.execute("SELECT kind FROM inodes WHERE ino=?", (expected,)).fetchone()
            if source is None:
                raise FileNotFoundError
            if source[0] != "file":
                raise IsADirectoryError
            links, = conn.execute("SELECT count(*) FROM entries WHERE ino=?", (expected,)).fetchone()
            if not links:
                raise FileNotFoundError
            conn.execute("INSERT INTO entries VALUES (?,?,?)", (parent, name, expected))
            return struct.pack("<I", links + 1)
        if op in ("create", "mkdir", "symlink"):
            if row:
                raise FileExistsError
            kind, type_bits = {"mkdir": ("dir", 0o040000), "create": ("file", 0o100000),
                               "symlink": ("symlink", 0o120000)}[op]
            mode = type_bits | (mode & 0o7777)
            conn.execute("UPDATE inode_sequence SET last=last+1")
            ino, = conn.execute("SELECT last FROM inode_sequence").fetchone()
            conn.execute("INSERT INTO inodes(ino,kind,mode,uid,gid,data) VALUES (?,?,?,?,?,?)",
                         (ino, kind, mode, uid, gid, target_path))
            conn.execute("INSERT INTO entries VALUES (?,?,?)", (parent, name, ino))
        else:
            if row is None:
                raise FileNotFoundError
            ino, = row
        if op in ("lookup", "create", "mkdir", "symlink"):
            metadata = conn.execute(METADATA, (ino,)).fetchone()
            reply = META.pack(*metadata)
            if metadata[2] & 0o170000 == 0o120000:
                target_path, = conn.execute("SELECT data FROM inodes WHERE ino=?", (ino,)).fetchone()
                reply += target_path + b"\0"
            return reply
        if ino != expected:
            raise FileNotFoundError
        kind, = conn.execute("SELECT kind FROM inodes WHERE ino=?", (ino,)).fetchone()
        if op == "rmdir":
            if kind != "dir":
                raise NotADirectoryError
            if conn.execute("SELECT 1 FROM entries WHERE parent=? LIMIT 1", (ino,)).fetchone():
                raise OSError(errno.ENOTEMPTY, "directory not empty")
        elif kind == "dir":
            raise IsADirectoryError
        conn.execute("DELETE FROM entries WHERE parent=? AND name=?", (parent, name))
        collect_unlinked(conn, ino)
        return b""


def file_operation(db, ino, op, payload):
    offset, = struct.unpack_from("<Q", payload)
    if offset > 2**63 - 1:
        raise OverflowError
    with closing(sqlite3.connect(db)) as conn, conn:
        if op == "read":
            count, = struct.unpack_from("<I", payload, 8)
            if count > IO_CHUNK:
                raise ValueError
            row = conn.execute(
                "SELECT substr(data, ?, ?) FROM inodes WHERE ino=? AND kind='file'",
                (min(offset + 1, 2**63 - 1), count, ino),
            ).fetchone()
            if row is None:
                raise FileNotFoundError
            return bytes(row[0] or b"")

        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute("SELECT length(data) FROM inodes WHERE ino=? AND kind='file'",
                           (ino,)).fetchone()
        if row is None:
            raise FileNotFoundError
        old_size, = row
        if op == "append":
            offset = old_size
        data = payload[8:]
        end = offset + len(data)
        size = end if op == "truncate" else max(old_size, end)
        if size > conn.getlimit(sqlite3.SQLITE_LIMIT_LENGTH):
            raise OverflowError
        if size > old_size:
            conn.execute("UPDATE inodes SET data=CAST(data || zeroblob(?) AS BLOB) WHERE ino=?",
                         (size - old_size, ino))
        elif size < old_size:
            conn.execute("UPDATE inodes SET data=substr(data, 1, ?) WHERE ino=?", (size, ino))
        if data:
            with conn.blobopen("inodes", "data", ino) as blob:
                blob.seek(offset)
                blob.write(data)
        return struct.pack("<QQ", end, size)


def initialize(db):
    with closing(sqlite3.connect(db)) as conn, conn:
        # Rebuild the legacy CHECK constraint atomically, retaining referenced inode IDs.
        conn.execute("PRAGMA foreign_keys = OFF")
        conn.execute("BEGIN IMMEDIATE")
        conn.execute("""
            CREATE TABLE IF NOT EXISTS inodes (
                ino INTEGER PRIMARY KEY,
                kind TEXT NOT NULL CHECK (kind IN ('dir', 'file', 'symlink')),
                data BLOB NOT NULL DEFAULT X''
            )
        """)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS entries (
                parent INTEGER NOT NULL REFERENCES inodes(ino),
                name TEXT NOT NULL,
                ino INTEGER NOT NULL REFERENCES inodes(ino),
                PRIMARY KEY (parent, name)
            )
        """)
        columns = {r[1] for r in conn.execute("PRAGMA table_info(inodes)")}
        if "mode" not in columns:
            conn.execute("ALTER TABLE inodes ADD COLUMN mode INTEGER NOT NULL DEFAULT 33206")
            conn.execute("UPDATE inodes SET mode=? WHERE kind='dir'", (0o40777,))
            conn.execute("ALTER TABLE inodes ADD COLUMN uid INTEGER NOT NULL DEFAULT 0")
            conn.execute("ALTER TABLE inodes ADD COLUMN gid INTEGER NOT NULL DEFAULT 0")
        conn.execute("CREATE TABLE IF NOT EXISTS handles(token BLOB PRIMARY KEY, ino INTEGER REFERENCES inodes)")
        schema, = conn.execute("SELECT sql FROM sqlite_master WHERE name='inodes'").fetchone()
        if "'symlink'" not in schema:
            conn.execute("""CREATE TABLE inodes_new (
                ino INTEGER PRIMARY KEY, kind TEXT NOT NULL CHECK(kind IN ('dir','file','symlink')),
                data BLOB NOT NULL DEFAULT X'', mode INTEGER NOT NULL DEFAULT 33206,
                uid INTEGER NOT NULL DEFAULT 0, gid INTEGER NOT NULL DEFAULT 0)""")
            conn.execute("""INSERT INTO inodes_new SELECT ino,kind,data,mode,uid,gid FROM inodes""")
            conn.execute("DROP TABLE inodes")
            conn.execute("ALTER TABLE inodes_new RENAME TO inodes")
            if conn.execute("PRAGMA foreign_key_check").fetchone():
                raise ValueError("Invalid inode references during migration")
        conn.execute("CREATE INDEX IF NOT EXISTS entries_ino ON entries(ino)")
        conn.execute("CREATE TABLE IF NOT EXISTS inode_sequence(last INTEGER NOT NULL)")
        if not conn.execute("SELECT 1 FROM inode_sequence").fetchone():
            conn.execute("INSERT INTO inode_sequence SELECT max(?,coalesce(max(ino),0)) FROM inodes", (ROOT+1,))
        if conn.execute("SELECT 1 FROM inodes WHERE ino = ?", (ROOT,)).fetchone():
            return
        conn.execute("INSERT INTO inodes(ino, kind, mode) VALUES (?, 'dir', ?)", (ROOT, 0o40777))
        ino = conn.execute("INSERT INTO inodes(kind, data) VALUES ('file', ?)",
                           (b"Hello from SQLite!\n",)).lastrowid
        conn.execute("INSERT INTO entries VALUES (?, ?, ?)", (ROOT, "hello.txt", ino))


def root_listing(db):
    body = bytearray(b"VTFS1")
    with closing(sqlite3.connect(db)) as conn:
        rows = conn.execute("""
            SELECT e.name, i.ino, length(i.data)
            FROM entries AS e JOIN inodes AS i ON i.ino = e.ino
            WHERE e.parent = ? AND i.kind = 'file' ORDER BY e.name
        """, (ROOT,))
        for name, ino, size in rows:
            name = name.encode("utf-8")
            if (not 1 <= len(name) <= 255 or b"/" in name or b"\0" in name
                    or name in (b".", b"..") or ino <= ROOT):
                raise ValueError("Invalid directory entry")
            if len(body) + RECORD.size + len(name) > BODY_LIMIT:
                raise ValueError("Root listing exceeds 64 KiB")
            body.extend(RECORD.pack(ino, size, len(name)))
            body.extend(name)
    return body


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        parts = self.path.strip("/").split("/")
        if len(parts) == 4 and parts[:2] == ["api", "dir"]:
            self.directory_request(parts[2], parts[3])
            return
        if len(parts) != 4 or parts[:2] != ["api", "file"]:
            self.send_error(404)
            return
        op = parts[3]
        if op not in ("read", "write", "append", "truncate"):
            self.send_error(404)
            return
        try:
            ino = int(parts[2])
            length = int(self.headers.get("Content-Length", ""))
            if not ROOT < ino < 2**63 or not 8 <= length <= IO_CHUNK + 8:
                raise ValueError
            if (op == "read" and length != 12 or op == "truncate" and length != 8
                    or op in ("write", "append") and length == 8):
                raise ValueError
            payload = self.rfile.read(length)
            if len(payload) != length:
                raise ValueError
            result = file_operation(self.server.db, ino, op, payload)
        except ValueError:
            self.send_error(400)
            return
        except FileNotFoundError:
            self.send_error(404)
            return
        except (OverflowError, sqlite3.DataError):
            self.send_error(413)
            return
        except sqlite3.Error:
            logging.exception("SQLite file operation failed")
            self.send_error(500)
            return
        self.reply(b"VTFS1" + result, "application/octet-stream")

    def directory_request(self, ino, op):
        if op not in ("stat", "list", "lookup", "create", "mkdir", "symlink", "rename",
                      "link", "unlink", "rmdir", "open", "close"):
            self.send_error(404)
            return
        try:
            ino = int(ino)
            count = int(self.headers.get("Content-Length", ""))
            limit = {"symlink": 12 + 255 + 1 + 4095, "rename": 30 + 2 * 255}.get(op, 267)
            if not ROOT <= ino < 2**63 or not 0 <= count <= limit:
                raise ValueError
            payload = self.rfile.read(count)
            if len(payload) != count:
                raise ValueError
            body = namespace(self.server.db, ino, op, payload)
        except (ValueError, OverflowError):
            self.send_error(400)
            return
        except OSError as err:
            if isinstance(err, FileExistsError):
                status = 409
            elif isinstance(err, FileNotFoundError):
                status = 404
            elif isinstance(err, NotADirectoryError):
                status = 422
            elif isinstance(err, IsADirectoryError):
                status = 403
            elif err.errno == errno.ENOTEMPTY:
                status = 423
            else:
                raise
            self.send_error(status)
            return
        except sqlite3.Error:
            logging.exception("SQLite namespace operation failed")
            self.send_error(500)
            return
        self.reply(b"VTFS1" + body, "application/octet-stream")

    def do_GET(self):
        if self.path == "/health":
            body, content_type = b"ok\n", "text/plain"
        elif self.path == "/api/root":
            try:
                body = root_listing(self.server.db)
            except (sqlite3.Error, ValueError):
                logging.exception("Cannot read VTFS root")
                self.send_error(500)
                return
            content_type = "application/octet-stream"
        else:
            self.send_error(404)
            return
        self.reply(body, content_type)

    def reply(self, body, content_type):
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bind", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--db", type=Path, default=Path(__file__).with_name("vtfs.db"))
    args = parser.parse_args()
    db = args.db.resolve()
    initialize(db)
    with ThreadingHTTPServer((args.bind, args.port), Handler) as server:
        server.db = db
        print(f"Serving {db} on http://{args.bind}:{server.server_port}", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass


if __name__ == "__main__":
    main()
