# SPDX-License-Identifier: BSD-2-Clause-Patent
# Copyright (c) 2026 Iqbal Ilmi (4Better)
# Donated under Volatility Foundation, Inc. Individual Contributor Licensing Agreement
#
# linux.ksmbd_files: list the files that clients of the in-kernel SMB server (ksmbd.ko)
# had open when the memory image was taken.

import logging
from typing import Dict, List, NamedTuple, Optional, Set, Tuple

from volatility3.framework import exceptions, interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.plugins.linux import ksmbd_sessions, smb3keys

vollog = logging.getLogger(__name__)

Struct = interfaces.objects.ObjectInterface

# The enum of ksmbd_file.f_state in fs/smb/server/vfs_cache.h
FILE_STATES = {0: "FP_NEW", 1: "FP_INITED", 2: "FP_CLOSED"}
NAME_MAX = 255
PATH_MAX = 4096
MAX_PATH_DEPTH = 2048

DURABLE_NOTE = (
    "no connection or share; possibly a durable handle that waits for its client to "
    "reconnect"
)
AMBIGUOUS_NOTE = "SessionId not shown: more than one session holds this file"
INSIDE_FS_NOTE = "path is relative to the root of its file system"
IN_SHARE_NOTE = "path is relative to the share, whose directory could not be read"


class Owner(NamedTuple):
    """The session a file belongs to, and that session's tree connections."""

    session: ksmbd_sessions.Session
    tcons: Set[int]
    doubtful: bool


class KsmbdFiles(interfaces.plugins.PluginInterface):
    """Lists the files opened by clients of the Linux in-kernel SMB server (ksmbd.ko)."""

    _required_framework_version = (2, 0, 0)
    _version = (0, 1, 2)

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return [
            requirements.ModuleRequirement(
                name="kernel", description="Linux kernel", architectures=["Intel64"]
            ),
            requirements.URIRequirement(
                name="ksmbd_isf",
                description="ISF (JSON) with the types of ksmbd.ko for this exact kernel",
                optional=False,
            ),
            requirements.VersionRequirement(
                name="ksmbd_sessions",
                component=ksmbd_sessions.KsmbdSessions,
                version=(0, 1, 0),
            ),
            requirements.VersionRequirement(
                name="smb3keys", component=smb3keys.Smb3Keys, version=(0, 11, 0)
            ),
        ]

    def _generator(self):
        ksmbd = ksmbd_sessions.Ksmbd.from_plugin(self, vollog, "files")
        if ksmbd is None:
            return
        # Every open file is in global_ft, and in the table of its session until the
        # client's connection is lost. Read both, so that damage to one is not fatal.
        owners: Dict[int, List[Owner]] = {}
        for session in ksmbd.sessions(ksmbd.connections()):
            where = f"of the session at {session.ses.vol.offset:#x}"
            table = session.ses.file_table
            files = self._table(ksmbd, table, f"The file table {where}")
            tcons: Set[int] = set()
            if files:
                entries, complete = ksmbd.entries(session.ses.tree_conns)
                tcons = set(entries)
                if not complete:
                    vollog.warning(
                        f"The share table {where} is damaged in this memory image; its "
                        "files cannot be checked against it"
                    )
            owner = Owner(session, tcons, bool(ksmbd.doubts(session)))
            for address in files:
                owners.setdefault(address, []).append(owner)
        files = dict.fromkeys(owners)
        found = ksmbd.symbol("global_ft")
        if found is not None:
            table = ksmbd.object("ksmbd_file_table", found[0])
            everywhere = self._table(ksmbd, table, "The global file table (global_ft)")
            files = dict.fromkeys([*everywhere, *owners])

        shown = 0
        for address in files:
            entry = ksmbd.object("ksmbd_file", address)
            if not self._is_linked(ksmbd, entry):
                ksmbd.damaged(f"The open file at {address:#x}", "it and other files")
                continue
            shown += 1
            yield (0, self._describe(ksmbd, entry, owners.get(address, [])))
        if not shown and ksmbd.complete:
            vollog.warning(
                "ksmbd.ko is loaded but no file objects were found in the tables that "
                "were read"
            )

    @staticmethod
    def _table(ksmbd: ksmbd_sessions.Ksmbd, table: Struct, what: str) -> List[int]:
        """The ksmbd_file addresses in a ksmbd_file_table."""
        try:
            if not table.idr:
                return []  # not set up yet, or already taken down
            entries, complete = ksmbd.entries(table.idr.dereference().idr_rt)
        except exceptions.InvalidAddressException:
            entries, complete = [], False
        if not complete:
            ksmbd.damaged(what, "files")
        return entries

    @staticmethod
    def _is_linked(ksmbd: ksmbd_sessions.Ksmbd, entry: Struct) -> bool:
        """Whether ksmbd_file.node is part of an intact list (of its ksmbd_inode)."""
        try:
            here = entry.node.vol.offset & ksmbd.mask
            return (
                ksmbd.pointer_at(int(entry.node.next) + 8) == here
                and ksmbd.pointer_at(int(entry.node.prev)) == here
            )
        except exceptions.InvalidAddressException:
            return False

    def _describe(
        self, ksmbd: ksmbd_sessions.Ksmbd, entry: Struct, owners: List[Owner]
    ):
        fields = smb3keys.FieldReader(ksmbd.layer, vollog)
        absent = renderers.NotAvailableValue()
        doubts = []
        subject = f"Open file at {entry.vol.offset:#x}"

        conn = fields.number("Client", lambda: int(entry.conn) & ksmbd.mask)
        tcon_address = fields.number("Share", lambda: int(entry.tcon) & ksmbd.mask)
        client = renderers.UnreadableValue() if conn is None else absent
        if conn:
            client = fields.read(
                "Client", ksmbd.client, ksmbd.object("ksmbd_conn", conn)
            )
        user = share_name = absent
        share = None
        if tcon_address is None:
            user = share_name = renderers.UnreadableValue()
        elif tcon_address:
            tcon = ksmbd.object("ksmbd_tree_connect", tcon_address)
            user = fields.read("User", lambda: ksmbd.name(tcon.user.name))
            share = fields.read("Share", lambda: tcon.share_conf.dereference())
            if isinstance(share, renderers.UnreadableValue):
                share_name, share = share, None
            else:
                share_name = fields.read("Share", lambda: ksmbd.name(share.name))
            try:
                if share is not None and not ksmbd.is_hashed(share.hlist):
                    doubts.append("share")
            except exceptions.InvalidAddressException:
                doubts.append("share cannot be checked")
        path = fields.read("Path", self._path, ksmbd, entry, share)
        if isinstance(path, tuple):
            path, relative_note, intact = path
            if not intact:
                doubts.append("path")
            if relative_note:
                fields.notes.append(relative_note)
        for what, value in (("user name", user), ("share name", share_name)):
            if not ksmbd.is_name(value):
                doubts.append(what)
        state = fields.number("Status", lambda: int(entry.f_state))
        if state is not None and state not in FILE_STATES:
            doubts.append(f"f_state {state}")

        shown_id = absent
        if owners:
            # A file has one session. If damage makes more of them name it, none is
            # shown, and the one that fits best decides whether the file looks intact.
            doubts += min(
                (self._owner_doubts(ksmbd, conn, tcon_address, o) for o in owners),
                key=lambda found: (len(found), found),
            )
            if conn == 0:
                doubts.append("no connection, although a session holds this file")
            if len(owners) == 1:
                ses = owners[0].session.ses
                shown_id = fields.read(
                    "SessionId", lambda: ksmbd_sessions.session_id(int(ses.id))
                )
            else:
                fields.notes.append(AMBIGUOUS_NOTE)
                places = sorted(o.session.ses.vol.offset for o in owners)
                vollog.warning(
                    f"{subject} is held by more than one session (at "
                    f"{', '.join(f'{place:#x}' for place in places)}); its session id "
                    "is not shown"
                )
        elif conn == 0 and tcon_address == 0:
            # The kernel clears both when it keeps a file without its connection.
            fields.notes.insert(0, DURABLE_NOTE)
        else:
            doubts.append("no session holds this file")

        if doubts:
            fields.notes.insert(0, ksmbd_sessions.DAMAGED_NOTE.format("file"))
            vollog.warning(f"{subject} has implausible values ({'; '.join(doubts)})")
        return (
            client,
            user,
            share_name,
            path,
            renderers.UnreadableValue()
            if state is None
            else FILE_STATES.get(state, f"unknown ({state})"),
            shown_id,
            fields.finish(subject),
        )

    @staticmethod
    def _owner_doubts(
        ksmbd: ksmbd_sessions.Ksmbd,
        conn: Optional[int],
        tcon_address: Optional[int],
        owner: Owner,
    ) -> List[str]:
        """Checks the connection and tree connection of a file against its session."""
        doubts = []
        ses = owner.session.ses
        if tcon_address:
            tcon = ksmbd.object("ksmbd_tree_connect", tcon_address)
            if tcon_address not in owner.tcons:
                doubts.append("tree connection")
            try:
                if int(tcon.user) != int(ses.user):
                    doubts.append("user")
            except exceptions.InvalidAddressException:
                doubts.append("user cannot be checked")
        if owner.doubtful:
            doubts.append("its session")
        if conn and not ksmbd.has_channel(
            ksmbd_sessions.Session(ksmbd.object("ksmbd_conn", conn), ses)
        ):
            # SMB 2.x sessions have no channels, only the one connection.
            if conn != owner.session.conn.vol.offset & ksmbd.mask:
                doubts.append("connection")
        return doubts

    @staticmethod
    def _path(
        ksmbd: ksmbd_sessions.Ksmbd, entry: Struct, share: Optional[Struct]
    ) -> Tuple[str, Optional[str], bool]:
        """(path, a note if it is only a relative one, whether it is intact).

        Goes up from the file's dentry to the directory of the share, whose full path
        ksmbd knows. A file without a share is followed to the root of its file system.
        """
        filp = ksmbd.kernel.object("file", offset=int(entry.filp), absolute=True)
        here = int(filp.f_path.dentry) & ksmbd.mask
        top = int(share.vfs_path.dentry) & ksmbd.mask if share is not None else None
        names: List[str] = []
        intact, seen = True, set()
        while here != top:
            if here in seen or len(seen) >= MAX_PATH_DEPTH:
                raise exceptions.InvalidAddressException(
                    ksmbd.layer.name, here, "the parents of this file form a loop"
                )
            seen.add(here)
            dentry = ksmbd.kernel.object("dentry", offset=here, absolute=True)
            parent = int(dentry.d_parent) & ksmbd.mask
            if parent == here:
                return "/" + "/".join(reversed(names)), INSIDE_FS_NOTE, intact
            name = smb3keys.read_c_string(ksmbd.layer, dentry.d_name.name, NAME_MAX + 1)
            if not isinstance(name, str) or not ksmbd.is_name(name) or "/" in name:
                name, intact = "?", False
            # hash_len holds the length in its upper half (include/linux/dcache.h).
            raw = ksmbd.layer.read(dentry.d_name.vol.offset + 4, 4)
            if len(name.encode()) != int.from_bytes(raw, "little"):
                intact = False
            names.append(name)
            here = parent
        base = smb3keys.read_c_string(ksmbd.layer, share.path, PATH_MAX)
        # Volatility cuts a text off at the first byte that is not UTF-8, so check that
        # it really ends where it seems to.
        if (
            not isinstance(base, str)
            or not ksmbd.is_name(base)
            or not base.startswith("/")
            or any(ksmbd.layer.read(int(share.path) + len(base.encode()), 1))
        ):
            return "/".join(reversed(names)) or ".", IN_SHARE_NOTE, False
        return "/".join([base.rstrip("/"), *reversed(names)]) or "/", None, intact

    def run(self):
        return renderers.TreeGrid(
            [
                ("Client", str),
                ("User", str),
                ("Share", str),
                ("Path", str),
                ("Status", str),
                ("SessionId(LE)", str),
                ("Note", str),
            ],
            self._generator(),
        )
