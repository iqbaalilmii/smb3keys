# SPDX-License-Identifier: BSD-2-Clause-Patent
# Copyright (c) 2026 Iqbal Ilmi (4Better)
# Donated under Volatility Foundation, Inc. Individual Contributor Licensing Agreement
#
# linux.ksmbd_sessions: list the SMB sessions of the in-kernel SMB server (ksmbd.ko)
# in a memory image, with the keys needed to decrypt their traffic.
# linux.ksmbd_files uses the Ksmbd class below for the files those sessions have open.

import ipaddress
import logging
from typing import Dict, Iterator, List, NamedTuple, Optional, Set, Tuple

from volatility3.framework import constants, exceptions, interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.framework.symbols import linux
from volatility3.framework.symbols.linux.utilities import modules as linux_modules
from volatility3.plugins.linux import smb3keys

vollog = logging.getLogger(__name__)

Struct = interfaces.objects.ObjectInterface

# Types and members the plugins read; a ksmbd ISF without them is the wrong file.
# conn_list was a list_head until Linux 6.17 and is a hash table since 6.18, but
# distributions backport that change (Ubuntu's 6.8.0-149 has the hash table), so the
# member that links a ksmbd_conn decides, not the kernel version.
CONN_LINKS = ("hlist", "conns_list")
REQUIRED_MEMBERS = {
    "ksmbd_conn": (CONN_LINKS, "sessions", "dialect", "cipher_type", "peer_addr"),
    "ksmbd_session": (
        "id",
        "dialect",
        "user",
        "state",
        "hlist",
        "sess_key",
        "ksmbd_chann_list",
        "tree_conns",
        "file_table",
        "smb3signingkey",
        "smb3encryptionkey",
        "smb3decryptionkey",
    ),
    "channel": ("conn",),
    "ksmbd_user": ("name",),
    "ksmbd_tree_connect": ("share_conf", "user"),
    "ksmbd_share_config": ("name", "path", "vfs_path", "hlist"),
    "ksmbd_file_table": ("idr",),
    "ksmbd_file": ("filp", "conn", "tcon", "node", "f_state"),
    "idr": ("idr_rt",),
}
# ksmbd_session.state, from fs/smb/common/smb2pdu.h
SESSION_VALID = 2
SESSION_STATES = {0: "expired", 1: "in progress", SESSION_VALID: "valid"}
AF_INET, AF_INET6 = 2, 10
AES128_CCM = 1
SMB30 = (0x0300, 0x0302)
MAX_BUCKETS = 1 << 20

DAMAGED_NOTE = (
    "implausible values: this {} is damaged in this image, "
    "or the ksmbd ISF does not match this kernel"
)


class CheckedXArray(linux.XArray):
    """Volatility's XArray, which also says whether it could read everything.

    The original skips what it cannot read without a message, and follows a wrong
    pointer. Here a node counts only if it names this tree as its own and its parent
    points back to it, and only once.
    """

    def entries(self, root: Struct) -> Tuple[List[int], bool]:
        """Addresses of all entries below root, and whether the tree is complete."""
        mask = self.vmlinux_layer.address_mask
        self._mask = mask
        self._root = root.vol.offset & mask
        self._seen = set()
        self._complete = True
        found: Dict[int, None] = {}
        try:
            self._head = int(root.xa_head) & mask
            if not self._head:
                return [], True
            if not self.vmlinux_layer.is_valid(self.untag_node(self._head)):
                return [], False
            for entry in self.get_entries(root):
                found[int(entry) & mask] = None
        except exceptions.InvalidAddressException:
            self._complete = False
        return list(found), self._complete

    def _iter_node(self, nodep, height):
        try:
            address = int(nodep) & self._mask
            if address in self._seen or not self._is_genuine(address, height):
                self._complete = False
                return
            self._seen.add(address)
            yield from super()._iter_node(nodep, height)
        except exceptions.InvalidAddressException:
            self._complete = False

    def _is_genuine(self, address: int, height: int) -> bool:
        node = self.nodep_to_node(address)
        if int(node.array) & self._mask != self._root:
            return False
        if int(node.shift) != (height - 1) * self.CHUNK_SHIFT:
            return False
        parent = int(node.parent) & self._mask
        if parent:
            slot = int(node.offset)
            if slot >= self.CHUNK_SIZE:
                return False
            back = int(self.nodep_to_node(parent).slots[slot]) & self._mask
        else:
            back = self._head
        if self.untag_node(back) != address:
            return False
        try:
            size = 8 * self.CHUNK_SIZE
            raw = self.vmlinux_layer.read(node.slots.vol.offset, size)
        except exceptions.InvalidAddressException:
            self._complete = False
        else:
            used = sum(any(raw[slot : slot + 8]) for slot in range(0, size, 8))
            if used != int(node.count):
                self._complete = False
        return True


class Session(NamedTuple):
    """One ksmbd_session with the connection it was reached from."""

    conn: Struct
    ses: Struct


class Ksmbd:
    """The ksmbd data in one memory image, for linux.ksmbd_sessions and _files.

    Damage is reported once per structure, as a warning that something may be
    missing. Everything that is returned was reached over links that point back.
    """

    def __init__(
        self,
        context: interfaces.context.ContextInterface,
        kernel_module_name: str,
        table_name: str,
        module: Struct,
        vollog: logging.Logger,
    ) -> None:
        self.context = context
        self.kernel = context.modules[kernel_module_name]
        self.layer = context.layers[self.kernel.layer_name]
        self.mask = self.layer.address_mask
        self.table = table_name
        self.module = module
        self.vollog = vollog
        self.xarray = CheckedXArray(context, kernel_module_name)
        self.complete = True
        self._channels: Dict[int, Set[int]] = {}  # connections by session

    @classmethod
    def from_plugin(
        cls,
        plugin: interfaces.plugins.PluginInterface,
        vollog: logging.Logger,
        wanted: str,
    ) -> Optional["Ksmbd"]:
        """Open ksmbd for a plugin, or say why that is not possible and return None."""
        context, kernel_name = plugin.context, plugin.config["kernel"]
        table = smb3keys.load_module_isf(
            context,
            plugin.config_path,
            kernel_name,
            "ksmbd",
            plugin.config["ksmbd_isf"],
        )
        release = smb3keys.Smb3Keys.kernel_release(context, kernel_name)
        problem = smb3keys.check_module_isf(
            table, "ksmbd", REQUIRED_MEMBERS, release, vollog
        )
        if problem:
            vollog.error(problem)
            return None
        module, complete = smb3keys.find_module(context, kernel_name, "ksmbd")
        if module is None and not complete:
            vollog.warning(
                "ksmbd.ko was not found, but the kernel's module list is damaged in "
                f"this memory image, so it may have been loaded; cannot list {wanted}"
            )
            return None
        if module is None:
            vollog.warning(
                "ksmbd.ko is not loaded in this memory image, so there are no "
                f"in-kernel SMB server {wanted} to report"
            )
            return None
        return cls(context, kernel_name, table.name, module, vollog)

    # Helpers

    def object(self, type_name: str, address: int) -> Struct:
        return self.context.object(
            self.table + constants.BANG + type_name,
            self.layer.name,
            offset=int(address) & self.mask,
        )

    def pointer_at(self, address: int) -> int:
        raw = self.layer.read(address & self.mask, 8)
        return int.from_bytes(raw, "little") & self.mask

    def symbol(self, name: str) -> Optional[Tuple[int, int]]:
        """(address, size) of a ksmbd symbol, or None after a warning."""
        try:
            found = smb3keys.Smb3Keys.find_module_symbol_entry(
                self.context, self.module, name
            )
        except exceptions.InvalidAddressException:
            found = None
        if found is None:
            self.complete = False
            self.vollog.warning(
                f"ksmbd.ko is loaded, but {name} was not found in its symbol table in "
                "memory (module symbols missing or unreadable)"
            )
        return found

    def damaged(self, what: str, lost: str) -> None:
        self.complete = False
        self.vollog.warning(
            f"{what} is damaged in this memory image; {lost} may be missing from the "
            "output"
        )

    def is_hashed(self, node: Struct) -> bool:
        """Whether an hlist_node is linked into a hash table: *pprev points to it."""
        return self.pointer_at(int(node.pprev)) == node.vol.offset & self.mask

    def entries(self, root: Struct) -> Tuple[List[int], bool]:
        return self.xarray.entries(root)

    def name(self, pointer) -> str:
        """A name in kernel memory; N/A if the pointer is NULL."""
        return smb3keys.read_c_string(self.layer, pointer)

    @staticmethod
    def is_name(value) -> bool:
        """False for text that cannot be a user, share or file name."""
        return not isinstance(value, str) or (
            bool(value) and value.isprintable() and "\ufffd" not in value
        )

    # Connections and sessions

    def connections(self) -> List[Struct]:
        """Every ksmbd_conn in conn_list, whichever of its two forms this kernel has."""
        found = self.symbol("conn_list")
        if found is None:
            return []
        address, size = found
        conn_type = self.table + constants.BANG + "ksmbd_conn"
        if self.context.symbol_space.get_type(conn_type).has_member("conns_list"):
            head = self.object("list_head", address)
            conns, complete = smb3keys.walk_list(
                self.layer, head, conn_type, "conns_list"
            )
        else:
            conns, complete = self._hash_table(address, size, conn_type, "hlist")
        if not complete:
            self.damaged(
                "The ksmbd connection list (conn_list)", "sessions and connections"
            )
        return conns

    def _hash_table(
        self, address: int, size: int, type_name: str, member: str
    ) -> Tuple[List[Struct], bool]:
        """Every entry of a kernel hash table (hlist_head[]), and if it is complete.

        An entry counts only if its pprev points to the pointer it was reached from,
        so a chain can neither leave the table nor loop.
        """
        offset = self.context.symbol_space.get_type(type_name).relative_child_offset(
            member
        )
        found, complete = [], bool(size) and size % 8 == 0 and size // 8 <= MAX_BUCKETS
        for here, there in self._buckets(address, size) if complete else ():
            if there is None:
                complete = False
                continue
            try:
                while there:
                    entry = self.context.object(
                        type_name,
                        self.layer.name,
                        offset=(there - offset) & self.mask,
                    )
                    link = getattr(entry, member)
                    if int(link.pprev) & self.mask != here:
                        complete = False
                        break
                    found.append(entry)
                    here, there = there, int(link.next) & self.mask
            except exceptions.InvalidAddressException:
                complete = False
        return found, complete

    def _buckets(self, address: int, size: int) -> Iterator[Tuple[int, Optional[int]]]:
        """(address, first entry) of every used bucket; None if it is unreadable."""
        for start in range(address, address + size, 512):
            length = min(512, address + size - start)
            try:
                raw = self.layer.read(start, length)
            except exceptions.InvalidAddressException:
                yield start, None
                continue
            for offset in range(0, length, 8):
                first = int.from_bytes(raw[offset : offset + 8], "little") & self.mask
                if first:
                    yield start + offset, first

    def sessions(self, conns: List[Struct]) -> List[Session]:
        """The sessions of the given connections."""
        found: Dict[int, Session] = {}
        for conn in conns:
            entries, complete = self.entries(conn.sessions)
            for address in entries:
                ses = self.object("ksmbd_session", address)
                try:
                    genuine = address not in found and self.is_hashed(ses.hlist)
                except exceptions.InvalidAddressException:
                    genuine = False
                if genuine:
                    found[address] = Session(conn, ses)
                else:
                    complete = False
            if not complete:
                self.damaged(
                    f"The session table of the connection at {conn.vol.offset:#x}",
                    "sessions",
                )
        self._add_missed_sessions(found, conns)
        return list(found.values())

    def _add_missed_sessions(
        self, found: Dict[int, Session], conns: List[Struct]
    ) -> None:
        """Compare with sessions_table, where ksmbd keeps every session a second time.

        In a hash chain, a next pointer overwritten with zeros looks like the regular
        end. Only this second path shows that something is missing behind it.
        """
        symbol = self.symbol("sessions_table")
        if symbol is None:
            return
        table_type = self.table + constants.BANG + "ksmbd_session"
        sessions, complete = self._hash_table(*symbol, table_type, "hlist")
        if not complete:
            self.damaged("The ksmbd session hash table (sessions_table)", "sessions")
        recovered = unmatched = 0
        for ses in sessions:
            address = ses.vol.offset & self.mask
            if address in found:
                continue
            conn = self._connection_of(ses, conns)
            if conn is None:
                unmatched += 1
            else:
                recovered += 1
                found[address] = Session(conn, ses)
        if recovered:
            self.complete = False
            self.vollog.warning(
                f"{recovered} session(s) were found only through sessions_table: the "
                "connection list, or the session table of a connection, is damaged in "
                "this memory image, or a multichannel session lost its first connection"
            )
        if unmatched:
            self.complete = False
            self.vollog.warning(
                f"{unmatched} session(s) in sessions_table cannot be matched with a "
                "connection and are not shown"
            )

    def _connection_of(self, ses: Struct, conns: List[Struct]) -> Optional[Struct]:
        """The connection a session names as its channel, if that can be confirmed."""
        known = {conn.vol.offset & self.mask for conn in conns}
        channels = sorted(self._channels_of(ses))
        # One that is still in the connection list first: with multichannel, the
        # connection that set up the session may be gone and its memory freed.
        for address in channels:
            if address in known:
                return self.object("ksmbd_conn", address)
        for address in channels:
            conn = self.object("ksmbd_conn", address)
            if ses.vol.offset & self.mask in self.entries(conn.sessions)[0]:
                return conn
        return None

    def has_channel(self, session: Session) -> bool:
        """Whether the session itself names this connection as one of its channels."""
        return session.conn.vol.offset & self.mask in self._channels_of(session.ses)

    def _channels_of(self, ses: Struct) -> Set[int]:
        """The addresses of the connections in ksmbd_session.ksmbd_chann_list."""
        key = ses.vol.offset
        if key not in self._channels:
            entries, _ = self.entries(ses.ksmbd_chann_list)
            self._channels[key] = set()
            for address in entries:
                try:
                    conn = int(self.object("channel", address).conn) & self.mask
                except exceptions.InvalidAddressException:
                    continue
                self._channels[key].add(conn)
        return self._channels[key]

    def doubts(self, session: Session) -> List[str]:
        """What is wrong with a session, although its links are intact."""
        conn, ses = session
        doubts = []

        def test(name, function):
            try:
                value, good = function()
            except exceptions.InvalidAddressException:
                return  # named as unreadable where the field is shown
            if not good:
                doubts.append(f"{name} {value}")

        def dialect():
            value = int(conn.dialect)
            good = value in smb3keys.KNOWN_DIALECTS and value == int(ses.dialect)
            return f"{value:#x}", good

        def channel():
            # Set up when an SMB 3.x session becomes valid.
            needed = int(ses.state) == SESSION_VALID and int(ses.dialect) >= SMB30[0]
            return "without a channel to its connection", (
                not needed or self.has_channel(session)
            )

        test("dialect", dialect)
        test("cipher", lambda: (int(conn.cipher_type), int(conn.cipher_type) <= 4))
        test("SessionId", lambda: (int(ses.id), int(ses.id) != 0))
        test("state", lambda: (int(ses.state), int(ses.state) in SESSION_STATES))
        test("session", channel)
        test("client", lambda: (self.client(conn), self._family(conn) is not None))
        return doubts

    def _family(self, conn: Struct) -> Optional[int]:
        raw = self.layer.read(conn.peer_addr.vol.offset, 2)
        family = int.from_bytes(raw, "little")
        return family if family in (AF_INET, AF_INET6) else None

    def client(self, conn: Struct) -> str:
        """The client's address and port, from ksmbd_conn.peer_addr."""
        family = self._family(conn)
        if family is None:
            return "unknown address family"
        size = 8 if family == AF_INET else 24
        raw = self.layer.read(conn.peer_addr.vol.offset, size)
        port = int.from_bytes(raw[2:4], "big")
        if family == AF_INET:
            return f"{ipaddress.IPv4Address(raw[4:8])}:{port}"
        address = ipaddress.IPv6Address(raw[8:24])
        # ksmbd listens on an IPv6 socket, so IPv4 clients appear as ::ffff:a.b.c.d.
        if address.ipv4_mapped:
            return f"{address.ipv4_mapped}:{port}"
        return f"[{address}]:{port}"


def session_id(value: int) -> str:
    """A session id as in linux.smb3keys: the 8 bytes as they appear on the wire."""
    return value.to_bytes(8, "little").hex()


class KsmbdSessions(interfaces.plugins.PluginInterface):
    """Lists the SMB sessions of the Linux in-kernel SMB server (ksmbd.ko) and their keys."""

    _required_framework_version = (2, 0, 0)
    _version = (0, 1, 0)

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
            requirements.BooleanRequirement(
                name="dump",
                description="Write the keys as a Wireshark key file (smb2_seskey_list) "
                "and tshark arguments (tshark_args.txt)",
                optional=True,
                default=False,
            ),
            requirements.VersionRequirement(
                name="smb3keys", component=smb3keys.Smb3Keys, version=(0, 11, 0)
            ),
            requirements.VersionRequirement(
                name="linux_modules", component=linux_modules.Modules, version=(3, 0, 0)
            ),
        ]

    def _generator(self):
        ksmbd = Ksmbd.from_plugin(self, vollog, "sessions")
        if ksmbd is None:
            return
        conns = ksmbd.connections()
        sessions = ksmbd.sessions(conns)
        uat_lines = []
        for session in sessions:
            row, line = self._describe(ksmbd, session)
            if line:
                uat_lines.append(line)
            elif self.config.get("dump", False):
                vollog.warning(
                    f"--dump: the session at {session.ses.vol.offset:#x} is not in the "
                    "key file, because its values are implausible, or its SessionId or "
                    "all of its keys are missing or unreadable"
                )
            yield (0, row)

        if not sessions and ksmbd.complete:
            vollog.warning(
                f"ksmbd.ko is loaded and has {len(conns)} client connection(s), but no "
                "SMB session"
                if conns
                else "ksmbd.ko is loaded but has no client connections"
            )
        if self.config.get("dump", False):
            # If something could not be read, "no sessions found" would be a wrong claim.
            found = len(sessions) or not ksmbd.complete
            smb3keys.write_key_files(self, uat_lines, found, vollog)

    @staticmethod
    def _describe(ksmbd: Ksmbd, session: Session):
        """One output row, and its key file line (None without session id or keys)."""
        conn, ses = session
        fields = smb3keys.FieldReader(ksmbd.layer, vollog)
        absent = renderers.NotApplicableValue()

        suid = fields.number("SessionId", lambda: int(ses.id))
        shown_id = renderers.UnreadableValue() if suid is None else session_id(suid)
        client = fields.read("Client", ksmbd.client, conn)
        user = fields.read(
            "User", lambda: ksmbd.name(ses.user.name) if ses.user else absent
        )
        state = fields.number("Status", lambda: int(ses.state))
        dialect = fields.number("Dialect", lambda: int(conn.dialect))
        cipher = fields.number("Cipher", lambda: int(conn.cipher_type))

        if cipher == 0 and dialect in SMB30:
            # These dialects do not negotiate a cipher: ksmbd leaves cipher_type at 0
            # and encrypts with AES-128-CCM, if both sides support encryption.
            keys = fields.read(
                "C2S key",
                lambda: (
                    fields.hex(ses.smb3decryptionkey, 16)
                    + fields.hex(ses.smb3encryptionkey, 16)
                ),
            )
            if not isinstance(keys, str) or keys.strip("0"):
                cipher = AES128_CCM
                fields.unreadable = [n for n in fields.unreadable if n != "C2S key"]

        # The server's view: it decrypts what the client sends, so its decryption key
        # is C2S. In cifs.ko (linux.smb3keys) it is the other way round.
        cipher_name, _, c2s, s2c = fields.encryption_keys(
            cipher, ses.smb3decryptionkey, ses.smb3encryptionkey, "ksmbd_session"
        )
        # ksmbd derives every key from the first 16 bytes (SMB2_NTLMV2_SESSKEY_SIZE).
        size = smb3keys.SESSION_KEY_LEN
        session_key = fields.read_key("Session key", fields.hex, ses.sess_key, size)
        if dialect is not None and dialect < SMB30[0]:
            signing_key = absent  # SMB 2.x signs with the session key
        else:
            signing_key = fields.read_key(
                "Signing key", fields.hex, ses.smb3signingkey, size
            )
        file_session_key = session_key
        try:
            whole = fields.hex(ses.sess_key, len(ses.sess_key))
        except exceptions.InvalidAddressException:
            file_session_key = ""
        else:
            if whole[2 * size :].strip("0"):
                # Not seen in a test yet, so do not let Wireshark derive keys from it.
                file_session_key = ""
                fields.notes.append(
                    f"ksmbd holds more than {size} bytes of session key; the first "
                    f"{size} are shown, and the key file has only the C2S/S2C keys"
                )

        if state is not None and state != SESSION_VALID and fields.zero:
            fields.notes.append("no keys yet: " + ", ".join(fields.zero))
            fields.zero = []
        doubts = ksmbd.doubts(session)
        if not ksmbd.is_name(user):
            doubts.append("user name")
        subject = f"Session at {ses.vol.offset:#x}"
        if doubts:
            fields.notes = [DAMAGED_NOTE.format("session")]
            vollog.warning(f"{subject} has implausible values ({'; '.join(doubts)})")
        note = fields.finish(subject)

        line = None
        if suid is not None and not doubts:
            line = smb3keys.uat_line(shown_id, file_session_key, s2c, c2s)
            if not any(line.split(",")[1:]):
                line = None
        unreadable = renderers.UnreadableValue()
        row = (
            shown_id,
            client,
            user,
            unreadable
            if state is None
            else SESSION_STATES.get(state, f"unknown ({state})"),
            unreadable if dialect is None else f"{dialect:#06x}",
            cipher_name,
            session_key,
            c2s,
            s2c,
            signing_key,
            note,
        )
        return row, line

    def run(self):
        return renderers.TreeGrid(
            [
                ("SessionId(LE)", str),
                ("Client", str),
                ("User", str),
                ("Status", str),
                ("Dialect", str),
                ("Cipher", str),
                ("Session key", str),
                ("C2S key", str),
                ("S2C key", str),
                ("Signing key", str),
                ("Note", str),
            ],
            self._generator(),
        )
