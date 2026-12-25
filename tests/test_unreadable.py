#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
# Copyright (c) 2026 Iqbal Ilmi (4Better)
# Donated under Volatility Foundation, Inc. Individual Contributor Licensing Agreement
"""What linux.smb3keys does when part of the SMB data cannot be read.

Loads the public sample once, then makes chosen addresses unreadable (single
fields, or whole 4 KiB pages as in a damaged image) and runs the plugin again.

Usage: PYTHONPATH=<volatility3 dir> python3 tests/test_unreadable.py
           <sample dir> <symbols dir> [--cache-path DIR] [--plugins DIR]

  <sample dir>   directory with smb3-client.lime
  <symbols dir>  directory that contains linux/<kernel ISF>
  --plugins      test another copy of the plugin (default: plugins/ of this repository)

Exit status: 0 if every check passes, 1 if one fails, 2 for wrong usage.
"""

import argparse
import json
import lzma
import os
import pathlib
import random
import sys
import tempfile
import time

from harness import PAGE, REPO, Image, absent, check, set_up
from volatility3.framework import constants
from volatility3.framework.symbols import intermed
from volatility3.framework.symbols.linux import extensions
from volatility3.framework.symbols.linux.utilities import modules as linux_modules

CIFS_ISF = REPO / "isf" / "cifs-6.8.0-149-generic.json.xz"
AES256, AES128 = "2744ee4b00000000", "8e3747fa00000000"
KEY_COLUMNS = ("Session key", "C2S key", "S2C key", "Signing key")


class Harness(Image):
    def __init__(self, args):
        set_up(args)
        from volatility3.plugins.linux import smb3keys

        image = pathlib.Path(args.sample, "smb3-client.lime")
        super().__init__(image, smb3keys.Smb3Keys, "cifs_isf", CIFS_ISF)
        kernel = self.context.modules[self.plugin.config["kernel"]]
        # The module's symbol table is not what is tested here; look it up once.
        lookup, known = self.cls.find_module_symbol, {}

        def cached(context, module, wanted):
            if wanted not in known:
                known[wanted] = lookup(context, module, wanted)
            return known[wanted]

        self.cls.find_module_symbol = staticmethod(cached)
        self.known_symbols = known

        table = intermed.IntermediateSymbolTable(
            context=self.context,
            config_path="test.cifs",
            name="cifs_test",
            isf_url=CIFS_ISF.as_uri(),
            native_types=self.context.symbol_space[kernel.symbol_table_name].natives,
            class_types={"list_head": extensions.list_head},
        )
        self.context.symbol_space.append(table)
        self.sessions = {}
        for server, ses, _ in self.cls.list_sessions(
            self.context, self.plugin.config["kernel"], table.name
        ):
            tcon = next(
                iter(
                    ses.tcon_list.to_list(
                        table.name + constants.BANG + "cifs_tcon", "tcon_list"
                    )
                )
            )
            name = int(ses.Suid).to_bytes(8, "little").hex()
            self.sessions[name] = {"server": server, "ses": ses, "tcon": tcon}

    def field(self, session, struct, name, skip=0):
        """The address range of one struct member (without its first `skip` bytes)."""
        member = getattr(self.sessions[session][struct], name)
        return (member.vol.offset + skip, member.vol.offset + member.vol.size)

    def page(self, session, struct):
        start = self.sessions[session][struct].vol.offset & ~(PAGE - 1)
        return (start, start + PAGE)

    def target(self, pointer):
        """The page a pointer points to."""
        start = int(pointer) & self.layer.address_mask & ~(PAGE - 1)
        return (start, start + PAGE)

    def page_before_cifs(self):
        """The page of an entry that precedes cifs in the kernel's module list."""
        kernel = self.plugin.config["kernel"]
        before = []
        for module in linux_modules.Modules.list_modules(self.context, kernel):
            if module.get_name() == "cifs":
                break
            before.append(module)
        start = before[len(before) // 2].vol.offset & ~(PAGE - 1)
        check(start != module.vol.offset & ~(PAGE - 1), "no module before cifs")
        return (start, start + PAGE)


def one(rows, session):
    found = [row for row in rows if row["SessionId(LE)"] == session]
    check(len(found) == 1, f"session {session} is missing from the output")
    return found[0]


def same_except(row, good, *changed):
    for name, value in good.items():
        if name not in changed:
            check(row[name] == value, f"column {name} changed to {row[name]!r}")


def no_partial_key(rows, lines, good):
    """Every key that is shown or written is one of the complete keys."""
    complete = {
        row[name]
        for row in good.values()
        for name in KEY_COLUMNS
        if not absent(row[name])
    }
    for row in rows:
        for name in KEY_COLUMNS:
            check(
                absent(row[name]) or row[name] in complete,
                f"{name} is not a complete key: {row[name]!r}",
            )
    for line in lines:
        fields = line.split(",")
        check(len(fields) == 4 and fields[0] in good, f"bad key file line {line!r}")
        check(any(fields[1:]), f"key file line without any key: {line!r}")
        for key in fields[1:]:
            check(not key or key in complete, f"incomplete key in the key file: {key}")


def main():
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("sample")
    parser.add_argument("symbols")
    parser.add_argument("--cache-path")
    parser.add_argument("--plugins", default=str(REPO / "plugins"))
    parser.add_argument(
        "--fuzz", type=int, default=100, help="random corruptions to try"
    )
    parser.add_argument("--seed", type=int, default=2026)
    parser.add_argument(
        "--part", default="1/1", help="run part I of N of the checks, e.g. 2/4"
    )
    args = parser.parse_args()
    args.symbols = os.path.abspath(args.symbols)
    if not pathlib.Path(args.sample, "smb3-client.lime").is_file():
        parser.error(f"no smb3-client.lime in {args.sample}")

    h = Harness(args)
    rows, messages, lines = h.run()
    good = {row["SessionId(LE)"]: row for row in rows}
    tests = []

    def test(name):
        return lambda function: tests.append((name, function))

    @test("undamaged image: two sessions, no message, two key file lines")
    def _():
        check(set(good) == {AES256, AES128}, f"sessions {sorted(good)}")
        check(not messages, f"unexpected message: {messages}")
        check(len(lines) == 2, f"{len(lines)} key file lines")
        no_partial_key(rows, lines, good)

    # One unreadable field: (struct, member, bytes that stay readable, columns it affects)
    fields = [
        ("ses", "ip_addr", 0, ["Server"]),
        ("ses", "user_name", 0, ["User"]),
        ("ses", "domainName", 0, ["User"]),
        ("ses", "sectype", 0, ["Auth"]),
        ("server", "sec_ntlmssp", 0, ["Auth"]),
        ("ses", "ses_status", 0, ["Status"]),
        ("tcon", "tree_name", 0, ["Shares"]),
        ("server", "dialect", 0, ["Dialect"]),
        ("ses", "auth_key", 0, ["Session key"]),
        ("ses", "smb3signingkey", 0, ["Signing key"]),
        ("ses", "smb3signingkey", 8, ["Signing key"]),
        ("ses", "smb3encryptionkey", 0, ["C2S key"]),
        ("ses", "smb3encryptionkey", 8, ["C2S key"]),
        ("ses", "smb3decryptionkey", 0, ["S2C key"]),
        ("ses", "smb3decryptionkey", 8, ["S2C key"]),
        ("server", "cipher_type", 0, ["Cipher", "C2S key", "S2C key"]),
    ]
    for struct, member, keep, columns in fields:
        part = f" from byte {keep}" if keep else ""

        @test(f"{struct}.{member}{part} unreadable: session kept, field marked")
        def _(struct=struct, member=member, keep=keep, columns=columns):
            rows, messages, lines = h.run(h.field(AES256, struct, member, keep))
            row = one(rows, AES256)
            check(one(rows, AES128) == good[AES128], "the other session changed")
            same_except(row, good[AES256], "Note", *columns)
            for column in columns:
                value = row[column]
                check(
                    absent(value) or "unreadable" in value,
                    f"{column} is not marked as unreadable: {value!r}",
                )
                check(
                    f"{column}" in row["Note"] and "unreadable" in row["Note"],
                    f"Note does not name {column}: {row['Note']!r}",
                )
            check("unreadable" in messages, "no visible message")
            no_partial_key(rows, lines, good)
            check(any(line.startswith(AES128) for line in lines), "other keys lost")

    @test("ses.Suid unreadable: session kept, not in the key file")
    def _():
        rows, messages, lines = h.run(h.field(AES256, "ses", "Suid"))
        check(len(rows) == 2, f"{len(rows)} rows")
        row = [r for r in rows if r["SessionId(LE)"] != AES128][0]
        check(absent(row["SessionId(LE)"]), "session id not marked")
        same_except(row, good[AES256], "SessionId(LE)", "Note")
        check("SessionId" in row["Note"], f"Note: {row['Note']!r}")
        check("key file" in messages, "no message that the key file lacks a session")
        check(len(lines) == 1, f"{len(lines)} key file lines")
        no_partial_key(rows, lines, good)

    @test("page with the session key missing: session kept, C2S/S2C still written")
    def _():
        ses = h.sessions[AES256]["ses"]
        rows, messages, lines = h.run(h.target(ses.auth_key.response))
        row = one(rows, AES256)
        check(absent(row["Session key"]), "session key not marked")
        check("Session key" in row["Note"], f"Note: {row['Note']!r}")
        check("unreadable" in messages, "no visible message")
        no_partial_key(rows, lines, good)
        check(len(lines) == 2, f"{len(lines)} key file lines")

    @test("user name cut off by a missing page: not shown as a complete name")
    def _():
        ses = h.sessions[AES256]["ses"]
        start = int(ses.user_name) & h.layer.address_mask
        rows, messages, _ = h.run((start + 3, start + 64))
        row = one(rows, AES256)
        check(absent(row["User"]), f"User shown as {row['User']!r}")
        check("User" in row["Note"], f"Note: {row['Note']!r}")
        check("unreadable" in messages, "no visible message")

    @test("page of a cifs_tcon missing: session kept, share list marked")
    def _():
        rows, messages, lines = h.run(h.page(AES256, "tcon"))
        row = one(rows, AES256)
        same_except(row, good[AES256], "Shares", "Note", "User")
        check(
            absent(row["Shares"]) or "unreadable" in row["Shares"],
            f"Shares: {row['Shares']!r}",
        )
        check("Shares" in row["Note"], f"Note: {row['Note']!r}")
        check(messages, "no visible message")
        no_partial_key(rows, lines, good)

    for lost, kept in ((AES256, AES128), (AES128, AES256)):
        for struct in ("ses", "server"):

            @test(f"page of the {struct} of {lost} missing: visible warning, rest kept")
            def _(lost=lost, kept=kept, struct=struct):
                rows, messages, lines = h.run(h.page(lost, struct))
                if h.page(lost, struct) != h.page(kept, struct):
                    one(rows, kept)
                check("missing" in messages, f"no visible warning; got: {messages!r}")
                check("no active kernel SMB mounts" not in messages, "wrong claim")
                no_partial_key(rows, lines, good)

    @test("pages of both servers missing: no rows, but not reported as 'no mounts'")
    def _():
        rows, messages, _ = h.run(h.page(AES256, "server"), h.page(AES128, "server"))
        check(not rows, "rows from missing memory")
        check("missing" in messages, f"no visible warning; got: {messages!r}")
        check("no active kernel SMB mounts" not in messages, "wrong claim")

    first = next(iter(good))
    second = AES128 if first == AES256 else AES256
    for value, name in ((0, "NULL"), (0x4141414141414141, "garbage")):

        @test(
            f"next pointer of the first server is {name}: both sessions kept, warning"
        )
        def _(value=value):
            link = h.field(first, "server", "tcp_ses_list")[0]
            rows, messages, lines = h.run(patches={link: value.to_bytes(8, "little")})
            check(one(rows, first) == good[first], "first session changed")
            check(one(rows, second) == good[second], "second session changed")
            check("missing" in messages, f"no visible warning; got: {messages!r}")
            check(len(lines) == 2, f"{len(lines)} key file lines")

    @test("implausible session key length: key not shown, session kept")
    def _():
        address = h.sessions[AES256]["ses"].auth_key.len.vol.offset
        rows, _, lines = h.run(patches={address: (0xFFFF).to_bytes(4, "little")})
        row = one(rows, AES256)
        same_except(row, good[AES256], "Session key", "Note")
        check(absent(row["Session key"]), "session key shown")
        check("65535" in row["Note"], f"Note: {row['Note']!r}")
        no_partial_key(rows, lines, good)

    @test("page of an earlier kernel module missing: cifs still found")
    def _():
        rows, messages, _ = h.run(h.page_before_cifs())
        check("not loaded" not in messages, "wrong claim: cifs.ko is not loaded")
        check(len(rows) == 2, f"{len(rows)} rows; messages: {messages!r}")

    @test("global_secflags unreadable: sessions kept")
    def _():
        address = h.known_symbols["global_secflags"]
        rows, messages, _ = h.run((address, address + 4))
        check(one(rows, AES256) == good[AES256], "AES-256 session changed")
        check(one(rows, AES128) == good[AES128], "AES-128 session changed")
        check("global_secflags" in messages, "no visible message")

    @test("16-byte key fields with AES-256: no truncated key shown or written")
    def _():
        isf = json.loads(lzma.open(CIFS_ISF).read())
        members = isf["user_types"]["cifs_ses"]["fields"]
        for name in ("smb3encryptionkey", "smb3decryptionkey"):
            check(members[name]["type"]["count"] == 32, "unexpected ISF")
            members[name]["type"]["count"] = 16
        with tempfile.TemporaryDirectory() as folder:
            path = pathlib.Path(folder, "cifs-short-keys.json")
            path.write_text(json.dumps(isf))
            rows, messages, lines = h.run(isf=path)
        row = one(rows, AES256)
        check(absent(row["C2S key"]) and absent(row["S2C key"]), "truncated key shown")
        check("C2S key" in row["Note"], f"Note: {row['Note']!r}")
        check(messages, "no visible message")
        no_partial_key(rows, lines, good)

    # Garbage and loops: nothing that is not a session may look like one.
    mask = h.layer.address_mask
    address = {
        (session, struct): h.sessions[session][struct].vol.offset & mask
        for session in good
        for struct in ("server", "ses", "tcon")
    }
    module_list = h.context.modules[h.plugin.config["kernel"]].object_from_symbol(
        "modules"
    )
    elsewhere = {
        "another kernel list": int(module_list.vol.offset) & mask,
        "the middle of a session": address[AES256, "ses"] + 0x200,
        "the other server's session": address[second, "ses"],
        "itself": None,
    }

    def pointer(value):
        return (value & (1 << 64) - 1).to_bytes(8, "little")

    def link(session, struct):
        """Address of the list_head that chains this struct."""
        member = {"server": "tcp_ses_list", "ses": "smb_ses_list", "tcon": "tcon_list"}
        return h.field(session, struct, member[struct])[0] & mask

    def only_real_sessions(rows, lines, kept=(AES256, AES128)):
        """The real sessions once each, nothing else, and only complete keys."""
        ids = [row["SessionId(LE)"] for row in rows]
        check(sorted(ids) == sorted(kept), f"sessions shown: {ids}")
        for row in rows:
            for name in KEY_COLUMNS:
                check(row[name] == good[row["SessionId(LE)"]][name], f"{name} changed")
        no_partial_key(rows, lines, good)

    for struct in ("server", "ses"):
        for name, target in elsewhere.items():

            @test(f"next pointer of a {struct} leads to {name}: no false session")
            def _(struct=struct, target=target):
                here = link(first, struct)
                rows, messages, lines = h.run(
                    patches={here: pointer(here if target is None else target)}
                )
                only_real_sessions(rows, lines)
                check("missing" in messages, f"no visible warning: {messages!r}")

    @test("server list loops back to its first entry: ends, no session twice")
    def _():
        rows, messages, lines = h.run(
            patches={link(second, "server"): pointer(link(first, "server"))}
        )
        only_real_sessions(rows, lines)
        check("missing" in messages, f"no visible warning: {messages!r}")

    @test("server list loops in both directions: ends, no session twice")
    def _():
        one_, two = link(first, "server"), link(second, "server")
        rows, messages, lines = h.run(
            patches={one_: pointer(one_), two + 8: pointer(two)}
        )
        only_real_sessions(rows, lines)
        check("missing" in messages, f"no visible warning: {messages!r}")

    @test("session list head leads to the other server's session: no session twice")
    def _():
        head = h.field(first, "server", "smb_ses_list")[0] & mask
        rows, messages, lines = h.run(patches={head: pointer(link(second, "ses"))})
        only_real_sessions(rows, lines)
        check("missing" in messages, f"no visible warning: {messages!r}")

    @test("share list loops: ends, session kept, no invented share")
    def _():
        here = link(AES256, "tcon")
        rows, _, lines = h.run(patches={here: pointer(here)})
        only_real_sessions(rows, lines)
        shares = one(rows, AES256)["Shares"].split(",")
        check(shares.count(good[AES256]["Shares"]) == 1, f"Shares: {shares}")
        check(set(shares) <= {good[AES256]["Shares"], "<unreadable>"}, f"{shares}")

    dice = random.Random(args.seed)
    for struct in ("ses", "server"):

        @test(f"contents of a {struct} overwritten: flagged, not in the key file")
        def _(struct=struct):
            start = address[AES256, struct] + 16  # the links stay intact
            size = h.sessions[AES256][struct].vol.size - 16
            for _ in range(5):
                patches = {start: dice.randbytes(size)}
                if struct == "server":  # the session list has to stay reachable
                    patches = {start + 16: dice.randbytes(size - 16)}
                rows, messages, lines = h.run(patches=patches)
                rows = [r for r in rows if r["SessionId(LE)"] != AES128]
                for row in rows:
                    check("implausible" in row["Note"], f"looks real: {row['Note']!r}")
                check("implausible" in messages, f"no visible warning: {messages!r}")
                check(
                    [line.split(",")[0] for line in lines] == [AES128],
                    f"{len(lines)} key file lines",
                )

    # Keys: complete or not at all.
    def zero_key(column, start, length):
        rows, messages, lines = h.run(patches={start: bytes(length)})
        row = one(rows, AES256)
        same_except(row, good[AES256], column, "Note")
        check(absent(row[column]), f"{column} shown as {row[column]!r}")
        check(column in row["Note"], f"Note: {row['Note']!r}")
        check(messages, "no visible message")
        no_partial_key(rows, lines, good)

    @test("page of the session key replaced by zeros: key not shown or written")
    def _():
        start = h.target(h.sessions[AES256]["ses"].auth_key.response)[0]
        zero_key("Session key", start, PAGE)

    @test("key field zeroed: key not shown or written")
    def _():
        start, end = h.field(AES256, "ses", "smb3encryptionkey")
        zero_key("C2S key", start, end - start)

    for length in (1, 8, 15, 17, 31, 33, 64):

        @test(f"session key length changed to {length}: no key of that length")
        def _(length=length):
            where = h.sessions[AES256]["ses"].auth_key.len.vol.offset
            rows, _, lines = h.run(patches={where: length.to_bytes(4, "little")})
            check(absent(one(rows, AES256)["Session key"]), "session key shown")
            no_partial_key(rows, lines, good)

    response = int(h.sessions[AES256]["ses"].auth_key.response) & mask
    places = {
        "Session key": (response, response + 16),
        "C2S key": h.field(AES256, "ses", "smb3encryptionkey"),
        "S2C key": h.field(AES256, "ses", "smb3decryptionkey"),
        "Signing key": h.field(AES256, "ses", "smb3signingkey"),
    }
    for column, (start, end) in places.items():

        @test(f"{column} cut off after each of its {end - start} bytes: never shown")
        def _(column=column, start=start, end=end):
            check(
                h.layer.read(start, end - start).hex() == good[AES256][column],
                "the test cuts the wrong bytes",
            )
            position = {"Session key": 1, "S2C key": 2, "C2S key": 3}.get(column)
            for cut in range(end - start):
                rows, _, lines = h.run((start + cut, end))
                check(absent(one(rows, AES256)[column]), f"shown, cut at byte {cut}")
                no_partial_key(rows, lines, good)
                for line in lines:
                    if position and line.startswith(AES256):
                        check(not line.split(",")[position], f"written, cut at {cut}")

    @test(f"{args.fuzz} random corruptions (seed {args.seed}): no false session or key")
    def _():
        # Everything but the key bytes themselves: a wrong key in intact memory
        # cannot be recognised from the image alone. The same is true for a session id
        # that became another number: cifs.ko keeps no second copy to compare with.
        # A session id that is zero or unreadable is still tested.
        ids = [h.field(session, "ses", "Suid")[0] for session in good]
        secret = [span for session in good for span in key_spans(session)]
        targets = list(address.values()) + [t for t in elsewhere.values() if t]
        slowest = 0
        for number in range(args.fuzz):
            patches, holes = {}, []
            for _ in range(dice.randint(1, 6)):
                (session, struct), start = dice.choice(list(address.items()))
                size = h.sessions[session][struct].vol.size
                where = start + 8 * dice.randrange(size // 8)
                if any(low < where + 8 and where < high for low, high in secret):
                    continue
                kind = dice.randrange(5)
                if kind == 0:
                    holes.append((where, where + dice.choice((8, 64, 512))))
                elif kind == 1:
                    patches[where] = bytes(8)
                elif kind == 2:
                    patches[where] = dice.randbytes(8)
                elif kind == 3:
                    patches[where] = pointer(dice.choice(targets))
                else:
                    where = link(session, struct) + dice.choice((0, 8))
                    patches[where] = pointer(dice.choice(targets))
            for where in ids:
                if any(patches.get(where, b"")):
                    del patches[where]
            before = time.monotonic()
            rows, messages, lines = h.run(*holes, patches=patches)
            slowest = max(slowest, time.monotonic() - before)
            try:
                false_sessions(rows, lines)
                if len(rows) < 2:
                    check(messages, "a session is missing without a message")
            except AssertionError as problem:
                changes = {hex(k): v.hex() for k, v in patches.items()}
                raise AssertionError(
                    f"corruption {number}: {problem}; patches {changes}, "
                    f"unreadable {[(hex(a), b - a) for a, b in holes]}"
                ) from None
        print(f"info  slowest of the {args.fuzz} runs: {slowest:.1f} s")

    def key_spans(session):
        ses = h.sessions[session]["ses"]
        begin = int(ses.auth_key.response) & mask
        fields = ("smb3encryptionkey", "smb3decryptionkey", "smb3signingkey")
        return [(begin, begin + 16)] + [h.field(session, "ses", f) for f in fields]

    def false_sessions(rows, lines):
        seen = []
        for row in rows:
            session = row["SessionId(LE)"]
            if absent(session) or "implausible" in row["Note"]:
                continue  # marked for the user
            check(session in good, f"unmarked false session {session}")
            seen.append(session)
            for name in KEY_COLUMNS:
                check(
                    absent(row[name]) or row[name] == good[session][name],
                    f"wrong {name} shown for {session}",
                )
        check(len(seen) == len(set(seen)), f"a session is shown twice: {seen}")
        for line in lines:
            session, *keys = line.split(",")
            check(session in good, f"false session {session} in the key file")
            expected = [good[session][n] for n in ("Session key", "S2C key", "C2S key")]
            check(any(keys), "key file line without a key")
            for key, right in zip(keys, expected):
                check(key in ("", right), f"wrong key in the key file for {session}")

    for struct in ("server", "ses", "tcon"):
        shared = h.page(AES256, struct) == h.page(AES128, struct)
        print(f"info  {struct} of both sessions on the same page: {shared}")
    part, parts = (int(number) for number in args.part.split("/"))
    tests = tests[part - 1 :: parts]
    failed = 0
    for name, function in tests:
        try:
            function()
            print(f"PASS  {name}", flush=True)
        except AssertionError as problem:
            failed += 1
            print(f"FAIL  {name}\n        {problem}")
        except Exception as problem:  # the plugin itself stopped
            failed += 1
            print(
                f"FAIL  {name}\n        plugin stopped: {type(problem).__name__}: {problem}"
            )
    print(f"{len(tests) - failed} of {len(tests)} passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
