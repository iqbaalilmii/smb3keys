#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
# Copyright (c) 2026 Iqbal Ilmi (4Better)
# Donated under Volatility Foundation, Inc. Individual Contributor Licensing Agreement
"""Tests of linux.ksmbd_sessions and linux.ksmbd_files.

[real] checks use the memory image as it is, or with parts of it made unreadable or
overwritten. The image has one connection, one session and one open file, so
[simulated] checks first write more ksmbd structures into it, as copies of the real
ones: three connections in one hash chain, an AES-256 session, a session of another
user, and a durable handle. They show how the plugins walk such structures, not that a
kernel really lays them out this way.

Usage: PYTHONPATH=<volatility3 dir> python3 tests/test_ksmbd.py
           <image> <ground truth> <symbols dir> [--cache-path DIR] [--plugins DIR]

  <ground truth>  saved output of `smbinfo keys` and /proc/fs/cifs/open_files
  <symbols dir>   directory that contains linux/<kernel ISF>

Exit status: 0 if every check passes, 1 if one fails, 2 for wrong usage.
"""

import argparse
import json
import lzma
import os
import pathlib
import random
import re
import sys
import tempfile
import time

from harness import PAGE, REPO, Image, absent, check, set_up
from volatility3.framework import constants

ISF = REPO / "isf" / "ksmbd-6.8.0-149-generic.json.xz"
CIFS_ISF = REPO / "isf" / "cifs-6.8.0-149-generic.json.xz"
KEYS = ("Session key", "C2S key", "S2C key", "Signing key")
ID = "SessionId(LE)"
NO_FILES = "no file objects were found in the tables that were read"
EMPTY = ("no client connections", "no SMB session", NO_FILES)


def pack(value, size=8):
    return (int(value) & (1 << 8 * size) - 1).to_bytes(size, "little")


def plain(rows):
    """Rows that can be compared: two absent values are never equal by themselves."""
    return [
        {k: type(v).__name__ if absent(v) else v for k, v in row.items()}
        for row in rows
    ]


class Harness(Image):
    def __init__(self, args):
        set_up(args)
        from volatility3.plugins.linux import ksmbd_files, ksmbd_sessions, smb3keys

        super().__init__(args.image, ksmbd_sessions.KsmbdSessions, "ksmbd_isf", ISF)
        # The second plugin uses the same kernel layer, so the damage applies to both.
        config, path = self.context.config, "plugins.KsmbdFiles"
        config[f"{path}.kernel"] = self.plugin.config["kernel"]
        config[f"{path}.ksmbd_isf"] = ISF.as_uri()
        for name in ("ksmbd_sessions", "smb3keys"):
            config[f"{path}.{name}"] = True
        self.files_plugin = ksmbd_files.KsmbdFiles(self.context, path)

        # The module's symbol table is not what is tested here; look it up once.
        lookup, self.symbols = smb3keys.Smb3Keys.find_module_symbol_entry, {}

        def cached(context, module, wanted):
            if wanted not in self.symbols:
                self.symbols[wanted] = lookup(context, module, wanted)
            return self.symbols[wanted]

        smb3keys.Smb3Keys.find_module_symbol_entry = staticmethod(cached)

        kernel = self.plugin.config["kernel"]
        self.kernel = self.context.modules[kernel]
        self.mask = self.layer.address_mask
        table = smb3keys.load_module_isf(
            self.context, "test", kernel, "ksmbd", ISF.as_uri()
        )
        self.table = table.name
        module, _ = smb3keys.find_module(self.context, kernel, "ksmbd")
        self.ksmbd = ksmbd_sessions.Ksmbd(
            self.context, kernel, table.name, module, ksmbd_sessions.vollog
        )
        ((self.conn, self.ses),) = self.ksmbd.sessions(self.ksmbd.connections())
        self.global_ft = self.ksmbd.object(
            "ksmbd_file_table", self.ksmbd.symbol("global_ft")[0]
        )
        ((file,), _) = self.ksmbd.entries(self.global_ft.idr.dereference().idr_rt)
        self.file = self.ksmbd.object("ksmbd_file", file)
        self.world = {}  # structures of the simulated checks

    def offset(self, type_name, member):
        table = self.table if type_name not in ("xa_node", "dentry") else None
        table = table or self.kernel.symbol_table_name
        kind = self.context.symbol_space.get_type(table + constants.BANG + type_name)
        return kind.relative_child_offset(member)

    def at(self, struct, member):
        """The address of a struct member."""
        return getattr(struct, member).vol.offset & self.mask

    def span(self, struct, member=None, skip=0):
        """The addresses of a struct, or of one member without its first bytes."""
        target = getattr(struct, member) if member else struct
        start = target.vol.offset & self.mask
        return (start + skip, start + target.vol.size)

    def page(self, address):
        start = int(address) & self.mask & ~(PAGE - 1)
        return (start, start + PAGE)

    def both(self, *holes, patches=None, isf=None, simulated=False):
        """(rows, messages, key file lines) of the sessions, (rows, messages) of the files."""
        patches = {**(self.world if simulated else {}), **(patches or {})}
        sessions = self.run(*holes, patches=patches, isf=isf)
        files = self.run(*holes, patches=patches, isf=isf, plugin=self.files_plugin)
        return sessions, files[:2]


class World:
    """Writes copies of the real structures into memory the plugins do not use."""

    def __init__(self, h, dice):
        self.h, self.dice = h, dice
        symbol = h.kernel.object_from_symbol("__log_buf")
        self.free = (symbol.vol.offset & h.mask) + 0x100
        self.blobs = {}
        self.buckets = {}
        self.structs = {}  # name: (address, type, size), for the random damage

    def put(self, label, type_name, source=None, size=None, **members):
        h = self.h
        if source is not None:
            size = source.vol.size
            data = bytearray(h.layer.read(source.vol.offset, size))
        else:
            data = bytearray(size)
        address, self.free = self.free, self.free + (size + 63 & ~63)
        self.blobs[address] = data
        self.structs[label] = (address, type_name, size)
        for member, value in members.items():
            self.set(label, member, value)
        return address

    def set(self, name, member, value, skip=0):
        address, type_name, _ = self.structs[name]
        where = self.h.offset(type_name, member) + skip
        value = value if isinstance(value, bytes) else pack(value)
        self.blobs[address][where : where + len(value)] = value

    def place(self, name, member):
        address, type_name, _ = self.structs[name]
        return address + self.h.offset(type_name, member)

    def text(self, name, text):
        address = self.put(name, None, size=len(text) + 1)
        self.blobs[address][: len(text)] = text.encode()
        return address

    def tree(self, name, root, slots):
        """An xa_node below the xarray at `root`; returns the value for xa_head."""
        size = 576
        node = self.put(
            name, "xa_node", size=size, array=root, count=pack(len(slots), 1)
        )
        for slot, value in slots.items():
            self.set(name, "slots", value, skip=8 * slot)
        return node | 2

    def link(self, name, member, before=None, head=None):
        """Put a list_head on its own, or an hlist_node behind the pointer `head`."""
        here = self.place(name, member)
        self.set(name, member, pack(here) + pack(here))
        return here

    def session(self, tag, sid, conn_args, user, cipher, dialect=0x311):
        """A connection with one session, tree connection and file table."""
        h, dice = self.h, self.dice
        conn = self.put(f"conn{tag}", "ksmbd_conn", h.conn, **conn_args)
        self.set(f"conn{tag}", "cipher_type", pack(cipher, 2))
        self.set(f"conn{tag}", "dialect", pack(dialect, 2))
        member = h.ses.user.dereference()
        name = self.text(f"username{tag}", user)
        account = self.put(f"user{tag}", "ksmbd_user", member, name=name)
        long = 32 if cipher in (3, 4) else 16
        keys = [dice.randbytes(n) for n in (16, long, long, 16)]
        ses = self.put(
            f"ses{tag}",
            "ksmbd_session",
            h.ses,
            id=sid,
            user=account,
            dialect=pack(dialect, 2),
            sess_key=keys[0].ljust(40, b"\0"),
            smb3decryptionkey=keys[1].ljust(32, b"\0"),
            smb3encryptionkey=keys[2].ljust(32, b"\0"),
            smb3signingkey=keys[3],
        )
        table, size = h.symbols["sessions_table"]
        used = set(self.buckets)
        bucket = next(
            a
            for a in range(table, table + size, 8)
            if a not in used and not h.layer.read(a, 8).strip(b"\0")
        )
        self.buckets[bucket] = pack(self.place(f"ses{tag}", "hlist"))
        self.set(f"ses{tag}", "hlist", pack(0) + pack(bucket))
        root = self.place(f"conn{tag}", "sessions")
        head = self.tree(f"sessions{tag}", root, {sid: ses})
        self.set(f"conn{tag}", "sessions", head, skip=8)
        channel = self.put(f"channel{tag}", "channel", size=24, conn=conn)
        root = self.place(f"ses{tag}", "ksmbd_chann_list")
        head = self.tree(f"channels{tag}", root, {5: channel})
        self.set(f"ses{tag}", "ksmbd_chann_list", head, skip=8)
        real = h.file.tcon.dereference()
        tcon = self.put(f"tcon{tag}", "ksmbd_tree_connect", real, user=account)
        root = self.place(f"ses{tag}", "tree_conns")
        head = self.tree(f"tcons{tag}", root, {2: tcon})
        self.set(f"ses{tag}", "tree_conns", head, skip=8)
        return conn, ses, tcon, dict(zip(KEYS, (k.hex() for k in keys)))

    def file(self, tag, conn, tcon, table=None):
        """A copy of the open file; `table` is the session that holds it."""
        address = self.put(
            f"file{tag}", "ksmbd_file", self.h.file, conn=conn, tcon=tcon
        )
        self.link(f"file{tag}", "node")
        if table:
            idr = self.h.global_ft.idr.dereference()
            new = self.put(f"idr{tag}", "idr", idr)
            self.set(
                table, "file_table", new, skip=self.h.offset("ksmbd_file_table", "idr")
            )
            root = self.place(f"idr{tag}", "idr_rt")
            self.set(
                f"idr{tag}", "idr_rt", self.tree(f"ids{tag}", root, {0: address}), 8
            )
        return address

    def patches(self):
        blobs = {address: bytes(data) for address, data in self.blobs.items()}
        return {**blobs, **self.buckets}


def main():
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    for name in ("image", "ground_truth", "symbols"):
        parser.add_argument(name)
    parser.add_argument("--cache-path")
    parser.add_argument("--plugins", default=str(REPO / "plugins"))
    parser.add_argument("--fuzz", type=int, default=100)
    parser.add_argument("--seed", type=int, default=2026)
    parser.add_argument("--part", default="1/1", help="part I of N of the checks")
    parser.add_argument("--only", default="", help="checks with this text in the name")
    args = parser.parse_args()
    args.symbols = os.path.abspath(args.symbols)
    for name in (args.image, args.ground_truth):
        if not pathlib.Path(name).is_file():
            parser.error(f"no such file: {name}")

    h = Harness(args)
    conn, ses, file = h.conn, h.ses, h.file
    mask = h.mask
    conn_list, table_size = h.symbols["conn_list"]
    bucket = int(conn.hlist.pprev) & mask
    ses_table, ses_table_size = h.symbols["sessions_table"]
    ses_bucket = int(ses.hlist.pprev) & mask
    check(ses_table <= ses_bucket < ses_table + ses_table_size, "sessions_table")
    everything = [(conn_list, conn_list + table_size)]
    everything.append((ses_table, ses_table + ses_table_size))
    dice = random.Random(args.seed)
    tests = []

    def test(kind, name):
        return lambda function: tests.append((f"[{kind}] {name}", function))

    (good_ses, ses_messages, good_lines), (good_files, file_messages) = h.both()

    # ---- the image as it is

    @test("real", "undamaged: keys, session id and file equal the ground truth")
    def _():
        check(not ses_messages + file_messages, f"{ses_messages} {file_messages}")
        check(len(good_ses) == len(good_files) == len(good_lines) == 1, "row counts")
        truth = pathlib.Path(args.ground_truth).read_text()

        def value(label):
            found = re.search(rf"{label}\s*:\s*((?:[0-9a-f]{{2}} ?)+)", truth, re.I)
            return found[1].replace(" ", "")

        row = good_ses[0]
        check(row[ID] == value("Session Id"), "session id")
        check(row["Session key"] == value("Session Key"), "session key")
        check(row["C2S key"] == value("ServerIn\\s+Key"), "C2S is not ServerIn")
        check(row["S2C key"] == value("ServerOut\\s+Key"), "S2C is not ServerOut")
        names = re.findall(r"^0x\S+ 0x\S+ 0x\S+ 0x\S+ \d+ \d+ \d+ (.+)$", truth, re.M)
        check([f["Path"].rsplit("/", 1)[1] for f in good_files] == names, "open files")
        check(good_files[0][ID] == row[ID], "session id of the file")
        key_file = [row[ID], row["Session key"], row["S2C key"], row["C2S key"]]
        check(good_lines[0].split(",") == key_file, "key file: id,session,S2C,C2S")

    @test("real", "the passkey of the user is never read")
    def _():
        user = ses.user.dereference()
        size = int(user.passkey_sz)
        check(0 < size < 256, "no passkey in this image")
        secret = [h.span(user, "passkey"), h.span(user, "passkey_sz")]
        start = int(user.passkey) & mask
        secret.append((start, start + size))
        result = h.both(*secret)  # reading any of these would fail
        check(result[0][0] == good_ses and result[1][0] == good_files, "rows changed")
        check(not result[0][1] + result[1][1], "messages")
        h.patches = {}
        value = h.layer.read(start, size)
        for rows in (good_ses, good_files):
            text = " ".join(str(v) for row in rows for v in row.values()).lower()
            check(value.hex() not in text, "passkey in the output")

    # ---- found nothing, or could not read it

    def nothing(result, expected, forbidden):
        rows, messages = result[:2]
        check(not rows, f"{len(rows)} rows")
        check(expected in messages, f"expected {expected!r}, got {messages!r}")
        for text in forbidden:
            check(text not in messages, f"wrong claim: {messages!r}")

    @test("real", "connection list empty: said so, and not called damaged")
    def _():
        sessions, files = h.both(patches={bucket: bytes(8), ses_bucket: bytes(8)})
        nothing(sessions, "no client connections", ["damaged"])
        check("damaged" not in files[1], files[1])
        # The file is still in global_ft, but no session holds it.
        check(len(files[0]) == 1 and "implausible" in files[0][0]["Note"], "file row")

    @test("real", "both session lists unreadable: called damaged, not empty")
    def _():
        sessions, files = h.both(*everything)
        nothing(sessions, "damaged", EMPTY)
        check("damaged" in files[1], files[1])

    @test("real", "connection list lost: session and file found through sessions_table")
    def _():
        for holes, patches in (
            ([everything[0]], {}),
            ([], {bucket: bytes(8)}),
            ([], {h.at(conn, "sessions") + 8: bytes(8)}),
        ):
            sessions, files = h.both(*holes, patches=patches)
            check(sessions[0] == good_ses, f"{len(sessions[0])} sessions")
            check(files[0] == good_files, f"{len(files[0])} files")
            for messages in (sessions[1], files[1]):
                check("only through sessions_table" in messages, messages)

    @test("real", "one page of the connection hash table unreadable: warning")
    def _():
        other = conn_list if bucket >= conn_list + PAGE else conn_list + 2 * PAGE
        sessions, _ = h.both((other, other + 512))
        check(sessions[0] == good_ses, "the readable session changed")
        check("damaged" in sessions[1], sessions[1])

    @test("real", "connection without a session: said so")
    def _():
        patches = {h.at(conn, "sessions") + 8: bytes(8), ses_bucket: bytes(8)}
        sessions, _ = h.both(patches=patches)
        nothing(sessions, "no SMB session", ["damaged"])

    @test("real", "session table unreadable: called damaged, not empty")
    def _():
        node = int(conn.sessions.xa_head) & mask & ~3
        for hole in (h.span(conn, "sessions"), (node, node + 576)):
            sessions, _ = h.both(hole)
            check(sessions[0] == good_ses, "not found through sessions_table")
            check("damaged" in sessions[1], sessions[1])
            sessions, _ = h.both(hole, everything[1])
            nothing(sessions, "damaged", EMPTY)

    def file_heads():
        return [
            t.idr.dereference().idr_rt.vol.offset + 8 & mask
            for t in (h.global_ft, ses.file_table)
        ]

    @test("real", "no open file: said so, and not called damaged")
    def _():
        _, files = h.both(patches={head: bytes(8) for head in file_heads()})
        nothing(files, NO_FILES, ["damaged"])

    @test("real", "both file tables unreadable: called damaged, not empty")
    def _():
        _, files = h.both(*[(head, head + 8) for head in file_heads()])
        nothing(files, "damaged", EMPTY)

    @test("real", "one of the two file tables unreadable: file found in the other")
    def _():
        for head in file_heads():
            _, files = h.both((head, head + 8))
            check(len(files[0]) == 1, f"{len(files[0])} rows")
            check(files[0][0]["Path"] == good_files[0]["Path"], "path")
            check("damaged" in files[1], files[1])

    for name in ("conn_list", "global_ft"):

        @test("real", f"symbol {name} not found: said so")
        def _(name=name):
            entry, h.symbols[name] = h.symbols[name], None
            try:
                sessions, files = h.both()
            finally:
                h.symbols[name] = entry
            check(name in files[1], files[1])
            check(NO_FILES not in files[1], "wrong claim")
            if name == "conn_list":
                check(sessions[0] == good_ses, "not found through sessions_table")
                check("conn_list was not found" in sessions[1], sessions[1])
            else:
                check(files[0] == good_files, "file lost, although a session holds it")

    # ---- wrong ISF

    def changed_isf(change, **options):
        isf = json.loads(lzma.open(ISF).read())
        change(isf)
        with tempfile.TemporaryDirectory() as folder:
            path = pathlib.Path(folder, "changed.json")
            path.write_text(json.dumps(isf))
            return h.both(isf=path, **options)

    @test("real", "ISF of another module, or of another kernel: refused")
    def _():
        def other(isf):
            source = isf["metadata"]["linux"]["types"][0]
            source["name"] = "ksmbd-6.8.0-31-generic.ko"

        for sessions, files in (h.both(isf=CIFS_ISF), changed_isf(other)):
            for result in (sessions, files):
                nothing(result, "make_module_isf.sh ksmbd 6.8.0-149-generic", EMPTY)

    # ---- one field unreadable

    fields = [
        (conn, "peer_addr", 0, ["Client"]),
        (conn, "dialect", 0, ["Dialect"]),
        (conn, "cipher_type", 0, ["Cipher", "C2S key", "S2C key"]),
        (ses, "user", 0, ["User"]),
        (ses, "state", 0, ["Status"]),
        (ses, "sess_key", 0, ["Session key"]),
        (ses, "sess_key", 8, ["Session key"]),
        (ses, "smb3decryptionkey", 0, ["C2S key"]),
        (ses, "smb3decryptionkey", 8, ["C2S key"]),
        (ses, "smb3encryptionkey", 0, ["S2C key"]),
        (ses, "smb3encryptionkey", 8, ["S2C key"]),
        (ses, "smb3signingkey", 0, ["Signing key"]),
    ]
    for struct, member, skip, columns in fields:

        @test(
            "real", f"{member} unreadable from byte {skip}: session kept, field marked"
        )
        def _(struct=struct, member=member, skip=skip, columns=columns):
            (rows, messages, lines), _ = h.both(h.span(struct, member, skip))
            check(len(rows) == 1, f"{len(rows)} rows")
            for name, value in rows[0].items():
                if name in columns:
                    check(absent(value), f"{name} shown as {value!r}")
                    check(name in rows[0]["Note"], f"Note: {rows[0]['Note']!r}")
                elif name != "Note":
                    check(value == good_ses[0][name], f"{name} changed to {value!r}")
            check("unreadable" in messages, f"no visible message: {messages!r}")
            only_complete(rows, lines, good_ses)

    @test("real", "session id unreadable: session kept, not in the key file")
    def _():
        (rows, messages, lines), _ = h.both(h.span(ses, "id"))
        check(len(rows) == 1 and absent(rows[0][ID]), "row")
        check("key file" in messages and not lines, "key file")

    # ---- the directory of the share

    share = file.tcon.share_conf.dereference()
    share_path, directory = h.at(share, "path"), int(share.path) & mask
    in_share = "path is relative to the share, whose directory could not be read"
    filp = h.kernel.object("file", offset=int(file.filp), absolute=True)
    # The file is the directory of the share itself.
    is_directory = {
        filp.f_path.dentry.vol.offset & mask: pack(share.vfs_path.dentry),
    }

    def only_in_share(patches, path):
        """The path is relative to the share, and the row is marked as damaged."""
        _, (rows, messages) = h.both(patches=patches)
        check(len(rows) == 1, f"{len(rows)} files")
        check(rows[0]["Path"] == path, f"Path {rows[0]['Path']!r}")
        note = rows[0]["Note"]
        check("implausible" in note and in_share in note, f"Note: {note!r}")
        check("root of its file system" not in note, f"Note: {note!r}")
        check("implausible" in messages, f"no warning: {messages!r}")

    @test("real", "directory of the share empty, broken or not absolute: marked")
    def _():
        for start, text in ((0, b"\0"), (1, b"\x01"), (1, b"\xff"), (0, b"x")):
            only_in_share({directory + start: text}, "terbuka.txt")

    @test("real", "directory of the share NULL: marked, not called file system root")
    def _():
        only_in_share({share_path: bytes(8)}, "terbuka.txt")
        only_in_share({share_path: bytes(8), **is_directory}, ".")

    @test("real", "share at /, a long path, the directory of a share: intact paths")
    def _():
        long, unused = "/" + "a" * 300, World(h, dice).free
        moved = {unused: long.encode() + b"\0", share_path: pack(unused)}
        for patches, path in (
            (moved, long + "/terbuka.txt"),
            ({directory: b"/\0"}, "/terbuka.txt"),
            ({directory: b"/\0", **is_directory}, "/"),
            (is_directory, good_files[0]["Path"].rsplit("/", 1)[0]),
        ):
            _, (rows, messages) = h.both(patches=patches)
            check(rows == [{**good_files[0], "Path": path}], f"{rows}")
            check(not messages, messages)

    # ---- keys: complete or not at all

    def only_complete(rows, lines, good):
        """Every key shown or written belongs to the session it is shown for."""
        by_id = {row[ID]: row for row in good}
        for row in rows:
            if absent(row[ID]):
                keys = {r[k] for r in good for k in KEYS if not absent(r[k])}
                for name in KEYS:
                    check(absent(row[name]) or row[name] in keys, f"partial {name}")
                continue
            right = by_id.get(row[ID])
            check(right is not None, f"false session {row[ID]}")
            for name in KEYS:
                check(absent(row[name]) or row[name] == right[name], f"wrong {name}")
        for line in lines:
            sid, *keys = line.split(",")
            check(sid in by_id and any(keys) and len(keys) == 3, f"line {line!r}")
            right = [by_id[sid][k] for k in ("Session key", "S2C key", "C2S key")]
            for key, expected in zip(keys, right):
                check(key in ("", expected), "wrong or incomplete key in the key file")

    places = {
        "Session key": "sess_key",
        "C2S key": "smb3decryptionkey",
        "S2C key": "smb3encryptionkey",
        "Signing key": "smb3signingkey",
    }
    for column, member in places.items():

        @test("real", f"{column} cut off after each byte, or zeroed: never shown")
        def _(column=column, member=member):
            start = h.at(ses, member)
            for cut in range(17):
                if cut < 16:
                    rows, messages, lines = h.run((start + cut, start + 16))
                else:
                    rows, messages, lines = h.run(patches={start: bytes(16)})
                check(absent(rows[0][column]), f"shown, cut at byte {cut}")
                check(column in rows[0]["Note"] and messages, "not reported")
                only_complete(rows, lines, good_ses)

    # ---- pointers into other memory

    module_list = h.kernel.object_from_symbol("modules").vol.offset & mask
    elsewhere = {
        "NULL": 0,
        "unmapped memory": 0x4141414141414141,
        "another kernel list": module_list,
        "the middle of the session": h.at(ses, "smb3signingkey"),
        "the connection": conn.vol.offset & mask,
        "the session": ses.vol.offset & mask,
        "the open file": file.vol.offset & mask,
    }
    node = int(conn.sessions.xa_head) & mask & ~3
    first_slot = h.offset("xa_node", "slots")
    links = {
        "the hash bucket": bucket,
        "the hash chain": h.at(conn, "hlist"),
        "the root of the session table": h.at(conn, "sessions") + 8,
        "the slot of the session": node + first_slot + 8 * int(ses.id),
        "another slot of the session table": node + first_slot + 8 * 40,
        "the root of the global file table": file_heads()[0],
        "the root of the session's file table": file_heads()[1],
    }

    def no_false_rows(sessions, files, all_ses, all_files, complete=True):
        """Unmarked rows are real ones, at most once; a missing one is announced."""
        rows, messages, lines = sessions
        real = [r for r in rows if "implausible" not in r["Note"] and not absent(r[ID])]
        ids = [r[ID] for r in real]
        check(len(ids) == len(set(ids)), f"a session is shown twice: {ids}")
        only_complete(real, lines, all_ses)
        if len(rows) < len(all_ses):
            check(messages, "a session is missing without a message")
        columns = ("Client", "User", "Share", "Path", "Status", ID)
        rows, messages = files
        check(len(rows) <= len(all_files), f"{len(rows)} files")
        for row in rows:
            if "implausible" in row["Note"] or "relative" in row["Note"]:
                continue
            fits = [
                f
                for f in all_files
                if all(absent(row[c]) or row[c] == f[c] for c in columns)
            ]
            check(fits, f"unmarked false file {[row[c] for c in columns]}")
        if len(rows) < len(all_files):
            check(messages, "a file is missing without a message")

    for where, address in links.items():

        @test("real", f"{where} points elsewhere: no false session or file, no loop")
        def _(where=where, address=address):
            for name, target in elsewhere.items():
                for tag in (0, 2) if "root" in where and target else (0,):
                    result = h.both(patches={address: pack(target | tag)})
                    try:
                        no_false_rows(*result, good_ses, good_files)
                    except AssertionError as problem:
                        raise AssertionError(
                            f"to {name}, tag {tag}: {problem}"
                        ) from None

    # ---- simulated structures

    world = World(h, dice)
    ipv6 = pack(10, 2) + (50001).to_bytes(2, "big") + bytes(4)
    ipv6 += bytes.fromhex("fd000000000000000000000000000022")
    ipv4 = pack(2, 2) + (50002).to_bytes(2, "big") + bytes([10, 9, 8, 7])
    conn_b, _, tcon_b, keys_b = world.session("B", 2, {"peer_addr": ipv6}, "dewi", 4)
    conn_c, _, _, keys_c = world.session("C", 3, {"peer_addr": ipv4}, "raka", 1)
    world.file("B", conn_b, tcon_b, table="sesB")
    world.file("D", 0, 0)
    # The copy of the session still names the real session's file table: give it none.
    file_table = h.offset("ksmbd_file_table", "idr")
    world.set("sesC", "file_table", 0, skip=file_table)
    real_link = h.at(conn, "hlist")
    chain = [real_link, world.place("connB", "hlist"), world.place("connC", "hlist")]
    # One chain: bucket -> real -> B -> C.
    world.set("connB", "hlist", pack(chain[2]) + pack(chain[0]))
    world.set("connC", "hlist", pack(0) + pack(chain[1]))
    ids = int(h.global_ft.idr.dereference().idr_rt.xa_head) & mask & ~3
    count = h.offset("xa_node", "count")
    free = [
        n
        for n in range(64)
        if not h.layer.read(ids + first_slot + 8 * n, 8).strip(b"\0")
    ]
    h.world = {
        **world.patches(),
        chain[0]: pack(chain[1]),
        ids + first_slot + 8 * free[0]: pack(world.structs["fileB"][0]),
        ids + first_slot + 8 * free[1]: pack(world.structs["fileD"][0]),
        ids + count: pack(h.layer.read(ids + count, 1)[0] + 2, 1),
    }
    (sim_ses, sim_messages, sim_lines), (sim_files, sim_file_messages) = h.both(
        simulated=True
    )

    @test("simulated", "three connections in one hash chain: all sessions and files")
    def _():
        check(not sim_messages + sim_file_messages, sim_messages + sim_file_messages)
        rows = {row[ID][:2]: row for row in sim_ses}
        check(sorted(rows) == ["01", "02", "03"], f"sessions {sorted(rows)}")
        check(rows["01"] == good_ses[0], "the real session changed")
        for sid, keys, user, client, cipher in (
            ("02", keys_b, "dewi", "[fd00::22]:50001", "AES-256-GCM"),
            ("03", keys_c, "raka", "10.9.8.7:50002", "AES-128-CCM"),
        ):
            row = rows[sid]
            check({k: row[k] for k in KEYS} == keys, f"keys of session {sid}")
            check(
                (row["User"], row["Client"], row["Cipher"]) == (user, client, cipher),
                f"session {sid}: {row}",
            )
        check(len(sim_lines) == 3, f"{len(sim_lines)} key file lines")
        check(len(sim_files) == 3, f"{len(sim_files)} files")
        users = [f["User"] for f in sim_files]
        check("dewi" in users and "spikeuser" in users, f"users {users}")

    durable = (
        "no connection or share; possibly a durable handle that waits for its client "
        "to reconnect"
    )
    inside_fs = "path is relative to the root of its file system"

    @test("simulated", "file without connection and share: possibly a durable handle")
    def _():
        row = [f for f in sim_files if f["Note"] == f"{durable}; {inside_fs}"]
        check(len(row) == 1, f"{len(row)} marked files")
        check(all(absent(row[0][c]) for c in ("Client", "User", "Share", ID)), f"{row}")
        check(row[0]["Path"].endswith("/terbuka.txt"), f"Path {row[0]['Path']!r}")

    @test("simulated", "file with only one of its two links cleared: marked as damaged")
    def _():
        where = world.place("fileD", "tcon")
        patches = {where: pack(world.structs["tconB"][0])}
        _, files = h.both(simulated=True, patches=patches)
        check(len(files[0]) == 3, f"{len(files[0])} files")
        check(not [f for f in files[0] if "durable" in f["Note"]], "called durable")
        _, files = h.both(patches={h.at(file, "conn"): bytes(8)})
        check("implausible" in files[0][0]["Note"], f"Note: {files[0][0]['Note']!r}")

    @test("simulated", "damaged file outside a share: both notes are kept")
    def _():
        patches = {world.place("fileD", "f_state"): pack(9, 4)}
        _, files = h.both(simulated=True, patches=patches)
        (row,) = [f for f in files[0] if f["Status"] == "unknown (9)"]
        for text in ("implausible", inside_fs):
            check(text in row["Note"], f"{text!r} not in the note {row['Note']!r}")

    @test("simulated", "file in the tables of two sessions: no session id, any order")
    def _():
        shared = {
            world.place("sesC", "file_table") + file_table: pack(ses.file_table.idr)
        }
        # The chain is bucket -> real -> B -> C; this is bucket -> C -> B -> real.
        reverse = {
            bucket: pack(chain[2]),
            chain[2]: pack(chain[1]) + pack(bucket),
            chain[1]: pack(chain[0]) + pack(chain[2]),
            chain[0]: pack(0) + pack(chain[1]),
        }
        seen = []
        for order in ({}, reverse):
            sessions, files = h.both(simulated=True, patches={**shared, **order})
            check(len(sessions[0]) == 3, f"{len(sessions[0])} sessions")
            check(len(files[0]) == len(sim_files), f"{len(files[0])} files")
            seen.append([r[ID] for r in sessions[0]])
            (row,) = [f for f in files[0] if f["User"] == good_files[0]["User"]]
            seen.append((row, files[1]))
        check(seen[0] == seen[2][::-1], f"order of the sessions {seen[0]} {seen[2]}")
        (first, warning), (second, _) = seen[1], seen[3]
        check(plain([first]) == plain([second]), f"{first[ID]!r} or {second[ID]!r}")
        check(absent(first[ID]), f"session id {first[ID]!r}")
        check("more than one session" in first["Note"], f"Note: {first['Note']!r}")
        check("more than one session" in warning, f"no warning: {warning!r}")
        for name in ("Client", "User", "Share", "Path", "Status"):
            check(first[name] == good_files[0][name], f"{name} {first[name]!r}")

    def multichannel():
        """A second connection for session B, as ksmbd_smb2_sess_setup() binds it.

        Only ksmbd_session.ksmbd_chann_list names the second connection; its own
        table of sessions stays empty. Each connection has one open file.
        """
        more = World(h, dice)
        more.free = world.free
        address = pack(2, 2) + (50003).to_bytes(2, "big") + bytes([10, 9, 8, 6])
        conn_e = more.put("connE", "ksmbd_conn", h.conn, peer_addr=address)
        more.set("connE", "cipher_type", pack(4, 2))
        more.set("connE", "sessions", bytes(8), skip=8)
        more.set("connE", "hlist", pack(0) + pack(chain[2]))
        channel = more.put("channelE", "channel", size=24, conn=conn_e)
        root = world.place("sesB", "ksmbd_chann_list")
        both = {5: world.structs["channelB"][0], 6: channel}
        channels = more.tree("channelsE", root, both)
        file_e = more.put("fileE", "ksmbd_file", file, conn=conn_e, tcon=tcon_b)
        more.link("fileE", "node")
        ids_root = world.place("idrB", "idr_rt")
        held = more.tree("idsE", ids_root, {0: world.structs["fileB"][0], 1: file_e})
        return conn_e, {
            **more.patches(),
            chain[2]: pack(more.place("connE", "hlist")),
            root + 8: pack(channels),
            ids_root + 8: pack(held),
            ids + first_slot + 8 * free[2]: pack(file_e),
            ids + count: pack(h.layer.read(ids + count, 1)[0] + 3, 1),
        }

    @test("simulated", "multichannel, two connections: each session and file once")
    def _():
        _, patches = multichannel()
        (rows, messages, lines), files = h.both(simulated=True, patches=patches)
        check(not messages + files[1], messages + files[1])
        check(rows == sim_ses and lines == sim_lines, f"{len(rows)} sessions")
        check(len(files[0]) == len(sim_files) + 1, f"{len(files[0])} files")
        clients = sorted(f["Client"] for f in files[0] if f["User"] == "dewi")
        check(clients == ["10.9.8.6:50003", "[fd00::22]:50001"], f"clients {clients}")
        ids_shown = {f[ID] for f in files[0] if f["User"] == "dewi"}
        check(ids_shown == {"0200000000000000"}, f"session ids {ids_shown}")

    @test("simulated", "multichannel, first connection gone: session shown once")
    def _():
        _, patches = multichannel()
        # Take connection B out of the chain: real -> C -> E.
        patches[chain[0]] = pack(chain[2])
        patches[chain[2] + 8] = pack(chain[0])
        (rows, messages, lines), _ = h.both(simulated=True, patches=patches)
        check(len(rows) == 3 and len(lines) == 3, f"{len(rows)} sessions")
        row = [r for r in rows if r[ID] == "0200000000000000"]
        check(len(row) == 1, f"session B shown {len(row)} times")
        check(row[0]["Client"] == "10.9.8.6:50003", f"Client {row[0]['Client']}")
        check({k: row[0][k] for k in KEYS} == keys_b, "keys")
        check("only through sessions_table" in messages, messages)

    @test("simulated", "one session in the tables of two connections: shown once")
    def _():
        conn_e, patches = multichannel()
        root = conn_e + h.offset("ksmbd_conn", "sessions")
        more = World(h, dice)
        more.free = max(patches.keys() & set(range(world.free, world.free + 65536)))
        more.free += 4096
        head = more.tree("sessionsE", root, {2: world.structs["sesB"][0]})
        patches.update(more.patches())
        patches[root + 8] = pack(head)
        (rows, _, lines), files = h.both(simulated=True, patches=patches)
        ids_shown = [r[ID] for r in rows]
        check(len(ids_shown) == len(set(ids_shown)) == 3, f"sessions {ids_shown}")
        check(len(lines) == 3, f"{len(lines)} key file lines")
        check(len(files[0]) == len(sim_files) + 1, f"{len(files[0])} files")
        # One session over two connections is not a conflict.
        shown = [(f[ID], f["Note"]) for f in files[0] if f["User"] == "dewi"]
        check(shown == [("0200000000000000", "")] * 2, f"files of B {shown}")

    def as_list(isf):
        """ksmbd_conn as in Linux before 6.18: conns_list instead of hlist."""
        members = isf["user_types"]["ksmbd_conn"]["fields"]
        link = members.pop("hlist")
        link["type"] = {"kind": "struct", "name": "list_head"}
        members["conns_list"] = link

    ring = [conn_list, *chain]
    list_patches = {}
    for i, here in enumerate(ring):
        after, before = ring[(i + 1) % 4], ring[i - 1]
        list_patches[here] = pack(after) + pack(before)
    # The clones are written as one block each, so change their links in there.
    list_world = dict(list_patches)

    @test(
        "simulated", "conn_list as a list (kernels before 6.18): same sessions, files"
    )
    def _():
        sessions, files = changed_isf(as_list, simulated=True, patches=list_world)
        check(
            plain(sessions[0]) == plain(sim_ses),
            f"{len(sessions[0])} sessions, {sessions[1]!r}",
        )
        check(plain(files[0]) == plain(sim_files), f"{len(files[0])} files")
        check(not sessions[1] + files[1], sessions[1] + files[1])

    @test("simulated", "conn_list as a list: empty, unreadable, and broken")
    def _():
        no_sessions = {a: bytes(8) for a in (ses_bucket, *world.buckets)}
        empty = {**list_world, **no_sessions, conn_list: pack(conn_list) * 2}
        sessions, _ = changed_isf(as_list, simulated=True, patches=empty)
        nothing(sessions, "no client connections", ["damaged"])
        sessions, _ = changed_isf(
            lambda isf: as_list(isf),
            simulated=True,
            patches={
                **list_world,
                **no_sessions,
                conn_list: pack(0x4141414141414141) * 2,
            },
        )
        nothing(sessions, "damaged", EMPTY)
        for target in (0, chain[0], chain[1], module_list):
            # One wrong pointer: the rest is found from the other end.
            broken = {**list_world, chain[0]: pack(target) + pack(conn_list)}
            if target == chain[1]:
                continue
            sessions, files = changed_isf(as_list, simulated=True, patches=broken)
            check(len(sessions[0]) == 3, f"{len(sessions[0])} sessions")
            check("damaged" in sessions[1], f"no warning: {sessions[1]!r}")
            no_false_rows(sessions, files, sim_ses, sim_files)

    @test("simulated", "hash chain broken or looping: ends, warning, nothing false")
    def _():
        for target in (0, chain[0], chain[1], bucket, module_list, 0x4141414141414141):
            block = world.structs["connB"][0]
            data = bytearray(h.world[block])
            where = chain[1] - block
            data[where : where + 8] = pack(target)
            sessions, files = h.both(simulated=True, patches={block: bytes(data)})
            check(len(sessions[0]) == 3, f"{len(sessions[0])} sessions")
            check("damaged" in sessions[1], "no visible warning")
            no_false_rows(sessions, files, sim_ses, sim_files)

    @test("simulated", "AES-256 key cut off after each byte: never shown or written")
    def _():
        for column, member in (
            ("C2S key", "smb3decryptionkey"),
            ("S2C key", "smb3encryptionkey"),
        ):
            start = world.place("sesB", member)
            for cut in range(32):
                h_world = {**h.world}
                rows, _, lines = h.run((start + cut, start + 32), patches=h_world)
                row = [r for r in rows if r[ID][:2] == "02"][0]
                check(absent(row[column]), f"{column} shown, cut at byte {cut}")
                only_complete(rows, lines, sim_ses)

    @test("simulated", "SMB 3.0 leaves cipher_type at 0: AES-128-CCM, unless no keys")
    def _():
        change = {
            h.at(conn, "dialect"): pack(0x300, 2),
            h.at(ses, "dialect"): pack(0x300, 2),
            h.at(conn, "cipher_type"): pack(0, 2),
        }
        rows, messages, lines = h.run(patches=change)
        check(rows[0]["Cipher"] == "AES-128-CCM", f"{rows[0]['Cipher']}")
        check(rows[0]["C2S key"] == good_ses[0]["C2S key"], "C2S key")
        check(lines == good_lines and not messages, messages)
        change[h.at(ses, "smb3encryptionkey")] = bytes(64)
        rows, messages, _ = h.run(patches=change)
        check(rows[0]["Cipher"].startswith("none"), f"{rows[0]['Cipher']}")
        check(absent(rows[0]["C2S key"]) and not messages, messages)

    @test("simulated", "session that is still authenticating: no keys, no false alarm")
    def _():
        change = {h.at(ses, "state"): pack(1, 4)}
        for member in places.values():
            low, high = h.span(ses, member)
            change[low] = bytes(high - low)
        rows, messages, lines = h.run(patches=change)
        check(rows[0]["Status"] == "in progress", f"{rows[0]['Status']}")
        check("no keys yet" in rows[0]["Note"] and not lines, rows[0]["Note"])
        check("only zeros" not in messages, messages)

    @test("simulated", "contents of session, connection or file overwritten: marked")
    def _():
        parts = (
            (ses, "sess_key", "ksmbd_chann_list"),
            (conn, "sessions", None),
            (file, "f_ci", "node"),
        )
        for struct, first, last in parts:
            low = h.at(struct, first) + (16 if first == "sessions" else 0)
            high = h.at(struct, last) if last else h.span(struct)[1]
            for _ in range(5):
                noise = {low: dice.randbytes(high - low)}
                if struct is ses:
                    noise = {h.at(ses, "id"): dice.randbytes(104)}
                sessions, files = h.both(patches=noise)
                rows = files[0] if struct is file else sessions[0]
                for row in rows:
                    check("implausible" in row["Note"], f"looks real: {row}")
                if struct is not file:
                    check(not sessions[2], "in the key file")

    def corrupt(seed, amount):
        dice = random.Random(seed)
        addresses = [world.place(f"conn{tag}", "peer_addr") for tag in ("B", "C")]
        real = {
            "conn": conn,
            "ses": ses,
            "file": file,
            "tcon": file.tcon.dereference(),
            "share": file.tcon.share_conf.dereference(),
        }
        spans = {n: (s.vol.offset & mask, s.vol.size) for n, s in real.items()}
        spans.update(
            {n: (a, size) for n, (a, kind, size) in world.structs.items() if kind}
        )
        spans["ids"], spans["sessions"] = (ids, 576), (node, 576)
        # What the image alone cannot show to be wrong: key bytes, and pointers to
        # (or characters of) names that are still valid text. Nor a file state or a
        # client address that became another valid one: 0 is FP_NEW, and any 16 bytes
        # are an IPv6 address.
        fixed = []
        for tag in ("", "B", "C"):
            for member in (*places.values(), "user"):
                size = (
                    40 if member == "sess_key" else 32 if "cryption" in member else 16
                )
                start = world.place(f"ses{tag}", member) if tag else h.at(ses, member)
                fixed.append((start, start + size))
        for name in ("userB", "userC"):
            fixed.append((spans[name][0], sum(spans[name])))
        fixed.append(h.span(file, "f_state"))
        for start in (h.at(conn, "peer_addr"), *addresses):
            fixed.append((start, start + 28))  # sizeof(struct sockaddr_in6)
        for tag in ("B", "D"):
            start = world.place(f"file{tag}", "f_state")
            fixed.append((start, start + 4))
        share = real["share"]
        fixed += [h.span(share, m) for m in ("name", "path", "vfs_path")]
        targets = (
            [start for start, _ in spans.values()] + list(elsewhere.values()) + chain
        )
        slowest = 0
        for number in range(amount):
            patches, holes = {}, []
            for _ in range(dice.randint(1, 5)):
                start, size = dice.choice(list(spans.values()))
                where = start + 8 * dice.randrange(size // 8)
                if any(low < where + 8 and where < high for low, high in fixed):
                    continue
                kind = dice.randrange(4)
                if kind == 0:
                    holes.append((where, where + dice.choice((8, 64, 512))))
                elif kind == 1:
                    patches[where] = bytes(8)
                elif kind == 2:
                    patches[where] = dice.randbytes(8)
                else:
                    patches[where] = pack(dice.choice(targets) | dice.choice((0, 0, 2)))
            before = time.monotonic()
            sessions, files = h.both(*holes, patches=patches, simulated=True)
            slowest = max(slowest, time.monotonic() - before)
            try:
                no_false_rows(sessions, files, sim_ses, sim_files)
            except AssertionError as problem:
                changes = {
                    f"{n}+{k - a:#x}": v.hex()
                    for k, v in patches.items()
                    for n, (a, size) in spans.items()
                    if a <= k < a + size
                }
                gaps = [
                    f"{n}+{a - s:#x}:{b - a}"
                    for a, b in holes
                    for n, (s, size) in spans.items()
                    if s <= a < s + size
                ]
                raise AssertionError(
                    f"corruption {number}: {problem}; patches {changes}; holes {gaps}"
                ) from None
        print(f"info  slowest of the {amount} runs: {slowest:.1f} s")

    for quarter in range(4):  # four checks, so that --part can spread them
        seed, amount = args.seed + quarter, args.fuzz // 4

        @test("simulated", f"{amount} random corruptions (seed {seed}): nothing false")
        def _(seed=seed, amount=amount):
            corrupt(seed, amount)

    part, parts = (int(number) for number in args.part.split("/"))
    tests = [entry for entry in tests if args.only in entry[0]]
    failed, chosen = 0, tests[part - 1 :: parts]
    for name, function in chosen:
        start = time.monotonic()
        try:
            function()
            print(f"PASS  {name} ({time.monotonic() - start:.0f} s)", flush=True)
        except AssertionError as problem:
            failed += 1
            print(f"FAIL  {name}\n        {problem}")
        except Exception as problem:  # the plugin itself stopped
            failed += 1
            print(f"FAIL  {name}\n        stopped: {type(problem).__name__}: {problem}")
    print(f"{len(chosen) - failed} of {len(chosen)} passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
