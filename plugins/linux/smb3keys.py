# SPDX-License-Identifier: BSD-2-Clause-Patent
# Copyright (c) 2026 Iqbal Ilmi (4Better)
# Donated under Volatility Foundation, Inc. Individual Contributor Licensing Agreement
#
# linux.smb3keys: list the SMB3 sessions of the Linux kernel SMB client (cifs.ko)
# in a memory image, with the keys needed to decrypt their traffic.

import ipaddress
import logging
import re
from typing import Iterator, List, Optional, Tuple

from volatility3.framework import constants, exceptions, interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.framework.objects import utility
from volatility3.framework.symbols import intermed
from volatility3.framework.symbols.linux import extensions
from volatility3.framework.symbols.linux.utilities import modules as linux_modules

vollog = logging.getLogger(__name__)

# SMB2 NEGOTIATE encryption cipher IDs, from include/../fs/smb/common/smb2pdu.h (v6.8):
# SMB2_ENCRYPTION_AES128_CCM 0x0001 ... SMB2_ENCRYPTION_AES256_GCM 0x0004
CIPHERS = {
    1: ("AES-128-CCM", 16),
    2: ("AES-128-GCM", 16),
    3: ("AES-256-CCM", 32),
    4: ("AES-256-GCM", 32),
}


UNREADABLE_TEXT = "<unreadable>"


def _complete_string(layer, address: int, text: str, max_length: int) -> str:
    """text as read from address, or InvalidAddressException if it was cut off.

    Volatility's string helpers stop at a missing page and return what came before
    it; a shortened name must not look like the real one.
    """
    length = min(len(text.encode()) + 1, max_length)  # with the terminating NUL
    if not layer.is_valid(address, length):
        raise exceptions.InvalidAddressException(
            layer.name, address, "string continues in unreadable memory"
        )
    return text


def read_c_string(layer, pointer, max_length: int = 256):
    """Read a NUL-terminated char* from kernel memory, or N/A if it is NULL."""
    if not pointer:
        return renderers.NotAvailableValue()
    text = utility.pointer_to_string(pointer, max_length)
    return _complete_string(layer, int(pointer), text, max_length)


def _read_char_array(layer, array) -> str:
    """Read a string stored in a char[] member."""
    text = utility.array_to_string(array)
    return _complete_string(layer, array.vol.offset, text, len(array))


# No kernel list the plugin reads is anywhere near this long.
MAX_LIST_ENTRIES = 10000


def walk_list(
    layer, head: interfaces.objects.ObjectInterface, type_name: str, member: str
) -> Tuple[List[interfaces.objects.ObjectInterface], bool]:
    """The entries of a kernel list, and whether the list is complete.

    list_head.to_list() ends without any message at an entry it cannot read, and
    follows a wrong pointer into whatever is there. Here an entry counts only if it
    points back to the one it was reached from, which unrelated memory does not do.
    If the list does not lead back to its head, the entries behind the damage are
    collected by walking backwards from the head, with the same check.
    """
    context = head._context
    offset = context.symbol_space.get_type(type_name).relative_child_offset(member)
    start = head.vol.offset & layer.address_mask

    def walk(ahead: str, back: str):
        found = {}
        link, here = head, start
        try:
            while len(found) < MAX_LIST_ENTRIES:
                there = int(getattr(link, ahead)) & layer.address_mask
                if there == start:
                    return found, True
                entry = context.object(
                    type_name, layer.name, offset=(there - offset) & layer.address_mask
                )
                link = getattr(entry, member)
                points_back = int(getattr(link, back)) & layer.address_mask == here
                if there in found or not points_back:
                    break
                found[there] = entry
                here = there
        except exceptions.InvalidAddressException:
            pass
        return found, False

    entries, complete = walk("next", "prev")
    if complete:
        return list(entries.values()), True
    behind, _ = walk("prev", "next")
    return list(entries.values()) + [
        entry for there, entry in reversed(behind.items()) if there not in entries
    ], False


def _enum_name(value: interfaces.objects.ObjectInterface) -> str:
    """Name of an enum value from the ISF (e.g. SES_GOOD), or the raw number."""
    try:
        return value.description
    except ValueError:
        return f"unknown ({int(value)})"


def _is_known_enum(name: str) -> bool:
    return not name.startswith("unknown (")


def _is_ip_address(text: str) -> bool:
    """Whether cifs_ses.ip_addr holds what the kernel writes there (%pI4 or %pI6)."""
    try:
        ipaddress.ip_address(text)
    except ValueError:
        return False
    return True


# global_secflags bits, from fs/smb/client/cifsglob.h (v6.8)
CIFSSEC_MAY_KRB5 = 0x00008
CIFSSEC_MAY_NTLMSSP = 0x00080
# Default of global_secflags (CIFSSEC_DEF = MAY_SIGN | MAY_NTLMV2 | MAY_NTLMSSP);
# only the NTLMSSP bit matters below. Used if the symbol cannot be read.
CIFSSEC_DEF_NTLMSSP_ONLY = CIFSSEC_MAY_NTLMSSP


def _effective_sectype(server, ses, global_secflags: int) -> str:
    """Authentication type the kernel actually used for this session.

    ses->sectype is only what the mount options requested ("Unspecified" by
    default). This mirrors smb2_select_sectype() in fs/smb/client/smb2pdu.c
    (v6.8), which /proc/fs/cifs/DebugData also uses for "Security type".
    """
    requested = _enum_name(ses.sectype)
    if requested in ("Kerberos", "RawNTLMSSP"):
        return requested
    if requested == "NTLMv2":
        return "RawNTLMSSP"
    if requested == "Unspecified":
        if server.sec_ntlmssp and global_secflags & CIFSSEC_MAY_NTLMSSP:
            return "RawNTLMSSP"
        if (server.sec_kerberos or server.sec_mskerberos) and (
            global_secflags & CIFSSEC_MAY_KRB5
        ):
            return "Kerberos"
    return "Unspecified"


# Session key lengths we accept from cifs_ses.auth_key.len: 16 bytes for NTLMSSP,
# RC4 and AES-128 Kerberos tickets, 32 for AES-256 tickets. Any other length is
# treated as damaged, because it would give a shortened or overlong key.
SESSION_KEY_LENGTHS = (16, 32)

AES256_SIGNING_NOTE = (
    "signing key derived with KDF L=256 (kernel generate_key); "
    "a Samba 4.19.5 server signs with L=128"
)


# MS-SMB2 Session.SessionKey is the first 16 bytes of the authentication key.
# Wireshark's smb2_seskey_list accepts at most 16 bytes in its Session Key field.
SESSION_KEY_LEN = 16
SMB311 = 0x0311


def _read_session_key(layer, ses) -> str:
    """cifs_ses.auth_key.response[0:auth_key.len] as hex, or N/A if there is none.

    NTLMSSP gives 16 bytes; Kerberos gives the GSS session key (32 bytes with
    aes256-cts-hmac-sha1-96).
    """
    length = int(ses.auth_key.len)
    pointer = ses.auth_key.response
    if not pointer or length not in SESSION_KEY_LENGTHS:
        return renderers.NotAvailableValue()
    return layer.read(int(pointer), length).hex()


# Members that were renamed: current name first, then older names. Ubuntu 22.04's
# 5.15 kernel still has cifs_ses.status and cifs_tcon.treeName.
SES_STATUS = ("ses_status", "status")
TREE_NAME = ("tree_name", "treeName")

# Types and members the plugin reads; a cifs ISF without them is the wrong file.
# A tuple stands for alternative names, one of which must exist.
REQUIRED_MEMBERS = {
    "TCP_Server_Info": ("tcp_ses_list", "smb_ses_list", "cipher_type", "dialect"),
    "cifs_ses": (
        "smb_ses_list",
        "Suid",
        "ip_addr",
        "auth_key",
        "sectype",
        SES_STATUS,
        "tcon_list",
        "smb3signingkey",
        "smb3encryptionkey",
        "smb3decryptionkey",
    ),
    "cifs_tcon": ("tcon_list", TREE_NAME),
}
# SMB2/3 dialect ids a cifs.ko session can have (fs/smb/common/smb2pdu.h).
KNOWN_DIALECTS = {0x0202, 0x0210, 0x0300, 0x0302, 0x0311}
# tools/make_module_isf.sh names the input file <module>-<kernel release>.ko, and
# dwarf2json records that name in metadata.linux.types[].name.
ISF_SOURCE_NAME = r"^{module}-(?P<release>\d+\.\d+[^/]*?)(?:\.debug)?\.ko$"
HOW_TO_BUILD_ISF = (
    "Build a matching ISF with: tools/{script} {release} <dwarf2json> <out_dir>"
)
IMPLAUSIBLE_NOTE = (
    "implausible values: the cifs ISF probably does not match this kernel"
)
DAMAGED_NOTE = "implausible values: this session is probably damaged in this image"

UAT_FILE_NAME = "smb2_seskey_list"
TSHARK_ARGS_FILE_NAME = "tshark_args.txt"


def _member(obj: interfaces.objects.ObjectInterface, names: Tuple[str, ...]):
    """The first of several alternative member names that obj has."""
    for name in names:
        if obj.has_member(name):
            return getattr(obj, name)
    raise AttributeError(f"none of {', '.join(names)}")


def smb_session_key(auth_key, dialect: Optional[int], cipher_id: Optional[int]):
    """The session key as the kernel reports it with CIFS_DUMP_FULL_KEY (smbinfo keys).

    Returns (key, note). For SMB 3.1.1 with AES-256-CCM/GCM the kernel derives the
    encryption keys from the whole authentication key (MS-SMB2 FullSessionKey);
    otherwise SMB uses its first 16 bytes (Session.SessionKey). Only Kerberos
    gives a key longer than 16 bytes. dialect and cipher_id are None if unreadable.
    """
    if not isinstance(auth_key, str) or len(auth_key) <= 2 * SESSION_KEY_LEN:
        return auth_key, ""
    full_bytes = len(auth_key) // 2
    if dialect is None or cipher_id is None:
        return auth_key, (
            f"authentication key is {full_bytes} bytes; how many of them SMB uses "
            "depends on the dialect and the cipher"
        )
    if dialect == SMB311 and cipher_id in (3, 4):
        return auth_key, (
            f"session key is the {full_bytes}-byte FullSessionKey; the key file "
            "gives Wireshark only the C2S/S2C keys"
        )
    return auth_key[: 2 * SESSION_KEY_LEN], (
        f"authentication key is {full_bytes} bytes; "
        f"SMB uses the first {SESSION_KEY_LEN} (SessionKey)"
    )


def uat_line(session_id: str, session_key, s2c, c2s) -> str:
    """One Wireshark 'SMB2 secret session keys' record: id,seskey,s2ckey,c2skey.

    Fields are bare hex (no quotes); an unknown field is left empty. The same
    text works as a line in the profile file and after "-o uat:smb2_seskey_list:".
    """
    if isinstance(session_key, str) and len(session_key) > 2 * SESSION_KEY_LEN:
        # A FullSessionKey (Kerberos with AES-256). Wireshark accepts at most 16
        # bytes here, and whenever a Session Key is given it re-derives the AES-256
        # keys from it, overwriting the explicit ones: wrong for a 32-byte
        # FullSessionKey. Without it, Wireshark uses the C2S/S2C keys as given.
        session_key = ""
    fields = [session_id] + [
        v if isinstance(v, str) else "" for v in (session_key, s2c, c2s)
    ]
    return ",".join(fields)


def load_module_isf(
    context: interfaces.context.ContextInterface,
    config_path: str,
    kernel_module_name: str,
    module: str,
    isf_url: str,
) -> interfaces.symbols.SymbolTableInterface:
    """Load the types of one kernel module (cifs, ksmbd) as a symbol table."""
    kernel = context.modules[kernel_module_name]
    table = intermed.IntermediateSymbolTable(
        context=context,
        config_path=interfaces.configuration.path_join(config_path, module),
        name=context.symbol_space.free_table_name(module),
        isf_url=isf_url,
        native_types=context.symbol_space[kernel.symbol_table_name].natives,
        class_types={"list_head": extensions.list_head},
    )
    context.symbol_space.append(table)
    return table


def isf_kernel_release(
    table: interfaces.symbols.SymbolTableInterface, module: str
) -> Optional[str]:
    """Kernel release recorded in an ISF built by make_module_isf.sh, or None."""
    metadata = table.metadata
    if metadata is None or not hasattr(metadata, "get_types_sources"):
        return None
    for source in metadata.get_types_sources():
        match = re.match(
            ISF_SOURCE_NAME.format(module=module), (source or {}).get("name", "")
        )
        if match:
            return match.group("release")
    return None


def missing_members(
    table: interfaces.symbols.SymbolTableInterface, required: dict
) -> List[str]:
    """'type.member' names a plugin needs but the ISF does not define."""
    missing = []
    for type_name, members in required.items():
        try:
            present = table.get_type(type_name).vol.members
        except exceptions.SymbolError:
            missing.append(type_name)
            continue
        for member in members:
            names = member if isinstance(member, tuple) else (member,)
            if not any(name in present for name in names):
                missing.append(f"{type_name}.{'|'.join(names)}")
    return missing


def check_module_isf(
    table, module: str, required: dict, release: Optional[str], vollog: logging.Logger
) -> Optional[str]:
    """Return an error message if a module's ISF cannot be used, else None."""
    script = "make_cifs_isf.sh" if module == "cifs" else f"make_module_isf.sh {module}"
    build_hint = HOW_TO_BUILD_ISF.format(
        script=script, release=release or "<kernel release>"
    )
    missing = missing_members(table, required)
    isf_release = isf_kernel_release(table, module)
    if missing:
        names = f"{', '.join(missing[:5])}{' ...' if len(missing) > 5 else ''}"
        if release is not None and isf_release == release:
            # The ISF is the right one; this version of the module just names a
            # member differently from every version the plugin knows.
            return (
                f"The {module} ISF matches kernel {release}, but its {module}.ko lacks "
                f"members this plugin reads: {names}. This {module}.ko version is "
                "not supported yet; please report it with the kernel release."
            )
        return (
            f"--{module}-isf is not a usable {module}.ko ISF: missing {names}. "
            f"{build_hint}"
        )
    if isf_release is None:
        vollog.warning(
            f"The {module} ISF does not record which kernel it was built for, so it "
            "cannot be checked against this image. Results are checked for "
            f"plausibility only. {build_hint}"
        )
    elif release is not None and isf_release != release:
        return (
            f"The {module} ISF was built for kernel {isf_release}, but this memory "
            f"image runs kernel {release}. Struct layouts differ between kernel "
            f"builds, so the keys would be wrong. {build_hint}"
        )
    return None


def find_module(
    context: interfaces.context.ContextInterface, kernel_module_name: str, name: str
) -> Tuple[Optional[interfaces.objects.ObjectInterface], bool]:
    """A loaded kernel module, and whether the whole module list could be read."""
    for module in linux_modules.Modules.list_modules(context, kernel_module_name):
        if module.get_name() == name:
            return module, True
    vmlinux = context.modules[kernel_module_name]
    modules, complete = walk_list(
        context.layers[vmlinux.layer_name],
        vmlinux.object_from_symbol("modules").cast("list_head"),
        vmlinux.symbol_table_name + constants.BANG + "module",
        "list",
    )
    for module in modules:
        if module.get_name() == name:
            return module, True
    return None, complete


class FieldReader:
    """Reads the fields of one output row, each on its own.

    A field that cannot be read completely becomes UnreadableValue and is named in
    the Note column and in a warning; the rest of the row is reported. A key is
    never shortened to the readable part.
    """

    def __init__(self, layer, vollog: logging.Logger) -> None:
        self.layer = layer
        self.vollog = vollog
        self.unreadable: List[str] = []
        self.zero: List[str] = []
        self.notes: List[str] = []

    def read(self, label: str, function, *args):
        try:
            return function(*args)
        except exceptions.InvalidAddressException:
            self.unreadable.append(label)
            return renderers.UnreadableValue()

    def number(self, label: str, function) -> Optional[int]:
        value = self.read(label, function)
        return value if isinstance(value, int) else None

    def read_key(self, label: str, function, *args):
        """A complete key; zeros are what a page lost at acquisition may contain."""
        key = self.read(label, function, *args)
        if isinstance(key, str) and not key.strip("0"):
            self.zero.append(label)
            return renderers.NotAvailableValue()
        return key

    def hex(self, field, length: int) -> str:
        """Exactly `length` bytes of a field; raises if any of them is unreadable."""
        return self.layer.read(field.vol.offset, length).hex()

    def encryption_keys(self, cipher_id: Optional[int], c2s_field, s2c_field, owner):
        """(cipher name, key length or None, C2S key, S2C key) of a session.

        The caller says which field is which direction: the client encrypts what it
        sends (C2S), the server encrypts what it sends (S2C). owner is the struct's
        name for the messages.
        """
        if cipher_id is None:
            # Without the cipher the key length is unknown: 16 bytes could be half a key.
            self.unreadable += ["C2S key", "S2C key"]
            unknown = renderers.UnreadableValue()
            return unknown, None, unknown, unknown
        if cipher_id not in CIPHERS:
            # No encryption negotiated (or an unknown cipher id): there are
            # no meaningful encryption/decryption keys to report.
            none = renderers.NotApplicableValue()
            return f"none ({cipher_id:#x})", None, none, none
        # The cipher decides the key size: 16 bytes for AES-128-*, 32 for AES-256-*.
        name, key_len = CIPHERS[cipher_id]
        field_len = min(len(c2s_field), len(s2c_field))
        if field_len < key_len:
            self.notes.append(
                f"C2S key and S2C key not shown: {name} needs {key_len} "
                f"bytes, but the ISF has {field_len}-byte key fields"
            )
            self.vollog.warning(
                f"cipher {name} needs {key_len} key bytes but the {owner} "
                f"field holds only {field_len}; not showing incomplete keys"
            )
            missing = renderers.NotAvailableValue()
            return name, key_len, missing, missing
        c2s = self.read_key("C2S key", self.hex, c2s_field, key_len)
        s2c = self.read_key("S2C key", self.hex, s2c_field, key_len)
        return name, key_len, c2s, s2c

    def finish(self, subject: str) -> str:
        """The Note column; also warns about everything that was not shown."""
        if self.zero:
            names = ", ".join(self.zero)
            self.notes.append(f"only zeros in this memory image: {names}")
            self.vollog.warning(
                f"{subject}: only zeros in this memory image, not shown: {names}"
            )
        if self.unreadable:
            names = ", ".join(dict.fromkeys(self.unreadable))
            self.notes.insert(0, f"unreadable in this memory image: {names}")
            self.vollog.warning(f"{subject}: unreadable in this memory image: {names}")
        return "; ".join(self.notes)


def write_key_files(
    plugin: interfaces.plugins.PluginInterface,
    uat_lines: List[str],
    found: int,
    vollog: logging.Logger,
) -> None:
    """Write the Wireshark key file and a ready-to-use tshark argument list."""
    if not uat_lines:
        reason = "no usable keys" if found else "no SMB sessions found"
        vollog.warning(f"--dump: {reason}, no key files written")
        return
    with plugin.open(UAT_FILE_NAME) as handle:
        handle.write(("\n".join(uat_lines) + "\n").encode())
    args = " ".join(f'-o "uat:smb2_seskey_list:{line}"' for line in uat_lines)
    with plugin.open(TSHARK_ARGS_FILE_NAME) as handle:
        handle.write((args + "\n").encode())
    vollog.info(
        f"--dump: wrote {len(uat_lines)} session(s) to {UAT_FILE_NAME} "
        f"and {TSHARK_ARGS_FILE_NAME}"
    )


class Smb3Keys(interfaces.plugins.PluginInterface):
    """Lists active SMB3 sessions of the Linux CIFS client (cifs.ko) and their keys."""

    _required_framework_version = (2, 0, 0)
    _version = (0, 11, 0)

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return [
            requirements.ModuleRequirement(
                name="kernel",
                description="Linux kernel",
                architectures=["Intel64"],
            ),
            requirements.URIRequirement(
                name="cifs_isf",
                description="ISF (JSON) with the types of cifs.ko for this exact kernel",
                optional=False,
            ),
            requirements.BooleanRequirement(
                name="dump",
                description="Write the keys as a Wireshark key file (smb2_seskey_list) "
                "and tshark arguments (tshark_args.txt); never includes passwords",
                optional=True,
                default=False,
            ),
            requirements.BooleanRequirement(
                name="show-secrets",
                description="Show cleartext credentials (cifs_ses.password); "
                "hidden by default because plugin output is often shared",
                optional=True,
                default=False,
            ),
            requirements.VersionRequirement(
                name="linux_modules", component=linux_modules.Modules, version=(3, 0, 0)
            ),
        ]

    @classmethod
    def find_module_symbol(
        cls,
        context: interfaces.context.ContextInterface,
        module: interfaces.objects.ObjectInterface,
        wanted: str,
    ) -> Optional[int]:
        """Return the address of `wanted` in a kernel module's symbol table."""
        found = cls.find_module_symbol_entry(context, module, wanted)
        return found[0] if found else None

    @staticmethod
    def find_module_symbol_entry(
        context: interfaces.context.ContextInterface,
        module: interfaces.objects.ObjectInterface,
        wanted: str,
    ) -> Optional[Tuple[int, int]]:
        """Return (address, size) of `wanted` in a kernel module's symbol table.

        module.get_symbol() stops after 4096 symbols (logged at debug level only),
        and cifs.ko has ~7000 (6950 in the public sample), so we walk
        module.get_symbols() ourselves without that limit.
        """
        layer = context.layers[module.vol.layer_name]
        for sym in module.get_symbols() or []:
            if sym.get_name() == wanted:
                return sym.st_value & layer.address_mask, int(sym.st_size)
        return None

    @staticmethod
    def kernel_release(
        context: interfaces.context.ContextInterface, kernel_module_name: str
    ) -> Optional[str]:
        """`uname -r` of the memory image (init_uts_ns.name.release), or None."""
        try:
            vmlinux = context.modules[kernel_module_name]
            uts = vmlinux.object_from_symbol("init_uts_ns")
            return utility.array_to_string(uts.name.release)
        except (exceptions.SymbolError, exceptions.InvalidAddressException):
            return None

    @classmethod
    def list_sessions(
        cls,
        context: interfaces.context.ContextInterface,
        kernel_module_name: str,
        cifs_table: str,
    ) -> Iterator[
        Tuple[
            interfaces.objects.ObjectInterface, interfaces.objects.ObjectInterface, int
        ]
    ]:
        """Yield (TCP_Server_Info, cifs_ses, global_secflags) for every SMB session.

        Logs a warning if part of a list is missing, because sessions may be missing too.
        """
        vmlinux = context.modules[kernel_module_name]
        layer = context.layers[vmlinux.layer_name]

        cifs_mod, modules_complete = find_module(context, kernel_module_name, "cifs")
        if cifs_mod is None and not modules_complete:
            vollog.warning(
                "cifs.ko was not found, but the kernel's module list is damaged in this "
                "memory image, so it may have been loaded; cannot list sessions"
            )
            return
        if cifs_mod is None:
            vollog.warning(
                "cifs.ko is not loaded in this memory image, so there are no "
                "kernel SMB client sessions to report"
            )
            return

        head_addr = cls.find_module_symbol(context, cifs_mod, "cifs_tcp_ses_list")
        if head_addr is None:
            vollog.warning(
                "cifs.ko is loaded, but cifs_tcp_ses_list was not found in its symbol "
                "table in memory (module symbols missing or unreadable); cannot list "
                "sessions"
            )
            return

        secflags = CIFSSEC_DEF_NTLMSSP_ONLY
        secflags_addr = cls.find_module_symbol(context, cifs_mod, "global_secflags")
        if secflags_addr is None:
            vollog.warning("global_secflags not found; assuming the kernel default")
        else:
            try:
                secflags = int(
                    vmlinux.object(
                        object_type="unsigned int", offset=secflags_addr, absolute=True
                    )
                )
            except exceptions.InvalidAddressException:
                vollog.warning(
                    "global_secflags is unreadable; assuming the kernel default"
                )

        # cifs_tcp_ses_list is a plain list_head; use the kernel's list_head type (with extension).
        head = vmlinux.object(object_type="list_head", offset=head_addr, absolute=True)

        server_type = cifs_table + constants.BANG + "TCP_Server_Info"
        ses_type = cifs_table + constants.BANG + "cifs_ses"
        found = 0
        servers, complete = walk_list(layer, head, server_type, "tcp_ses_list")
        if not complete:
            vollog.warning(
                "The SMB server list (cifs_tcp_ses_list) is damaged in this memory "
                "image; sessions may be missing from the output"
            )
        for server in servers:
            sessions, sessions_complete = walk_list(
                layer, server.smb_ses_list, ses_type, "smb_ses_list"
            )
            if not sessions_complete:
                complete = False
                vollog.warning(
                    f"The session list of the SMB server at {server.vol.offset:#x} is "
                    "damaged in this memory image; sessions may be missing from the "
                    "output"
                )
            for ses in sessions:
                found += 1
                yield server, ses, secflags
        if not found and complete:
            vollog.warning(
                "cifs.ko is loaded but has no SMB sessions (no active kernel SMB mounts)"
            )

    def _generator(self):
        kernel = self.context.modules[self.config["kernel"]]
        layer = self.context.layers[kernel.layer_name]

        cifs_table = load_module_isf(
            self.context,
            self.config_path,
            self.config["kernel"],
            "cifs",
            self.config["cifs_isf"],
        )

        release = self.kernel_release(self.context, self.config["kernel"])
        problem = check_module_isf(
            cifs_table, "cifs", REQUIRED_MEMBERS, release, vollog
        )
        if problem:
            vollog.error(problem)
            return
        tcon_type = cifs_table.name + constants.BANG + "cifs_tcon"
        show_secrets = self.config.get("show-secrets", False)
        uat_lines = []
        self._warned_implausible = False
        found = 0

        for server, ses, secflags in self.list_sessions(
            self.context, self.config["kernel"], cifs_table.name
        ):
            found += 1
            row, line = self._describe_session(
                layer, server, ses, secflags, tcon_type, show_secrets
            )
            if line:
                uat_lines.append(line)
            elif self.config.get("dump", False):
                vollog.warning(
                    f"--dump: the session at {ses.vol.offset:#x} is not in the key file, "
                    "because its values are implausible, or its SessionId or all of its "
                    "keys are unreadable"
                )
            yield (0, row)

        if self.config.get("dump", False):
            write_key_files(self, uat_lines, found, vollog)

    def _describe_session(
        self, layer, server, ses, secflags: int, tcon_type: str, show_secrets: bool
    ):
        """One output row, and its key file line (None without session id or keys)."""
        fields = FieldReader(layer, vollog)
        read, read_key, notes = fields.read, fields.read_key, fields.notes

        suid = fields.number("SessionId", lambda: int(ses.Suid))
        dialect = fields.number("Dialect", lambda: int(server.dialect))
        cipher_id = fields.number("Cipher", lambda: int(server.cipher_type))

        session_id = renderers.UnreadableValue()
        if suid is not None:
            session_id = suid.to_bytes(8, "little").hex()

        # The client encrypts with its encryption key, so that one is C2S.
        cipher_name, key_len, c2s, s2c = fields.encryption_keys(
            cipher_id, ses.smb3encryptionkey, ses.smb3decryptionkey, "cifs_ses"
        )
        signing_key = read_key(
            "Signing key",
            fields.hex,
            ses.smb3signingkey,
            len(ses.smb3signingkey),
        )
        session_key, key_note = smb_session_key(
            read_key("Session key", _read_session_key, layer, ses), dialect, cipher_id
        )
        if key_note:
            notes.append(key_note)
        if isinstance(session_key, renderers.NotAvailableValue):
            length = int(ses.auth_key.len)
            if length and length not in SESSION_KEY_LENGTHS:
                notes.append(f"Session key not shown: implausible length {length}")
        if key_len == 32:
            notes.append(AES256_SIGNING_NOTE)

        server_addr = read("Server", lambda: _read_char_array(layer, ses.ip_addr))
        user = read("User", lambda: read_c_string(layer, ses.user_name))
        domain = read("User", lambda: read_c_string(layer, ses.domainName))
        if isinstance(user, str):
            if isinstance(domain, renderers.UnreadableValue):
                user = f"{UNREADABLE_TEXT}\\{user}"
            elif isinstance(domain, str) and domain:
                user = f"{domain}\\{user}"
        if not show_secrets:
            password = "hidden"
        elif ses.has_member("password"):
            # read at most 512 bytes; longer passwords are shown truncated
            password = read(
                "Password",
                lambda: read_c_string(layer, ses.password, max_length=512),
            )
        else:
            password = renderers.NotAvailableValue()
        auth = read("Auth", _effective_sectype, server, ses, secflags)
        requested = None
        if isinstance(auth, str):
            requested = _enum_name(ses.sectype)
        status = read("Status", lambda: _enum_name(_member(ses, SES_STATUS)))

        tcons, complete = walk_list(layer, ses.tcon_list, tcon_type, "tcon_list")
        shares = []
        for tcon in tcons:
            name = read(
                "Shares", lambda: _read_char_array(layer, _member(tcon, TREE_NAME))
            )
            shares.append(name if isinstance(name, str) else UNREADABLE_TEXT)
        if not complete:
            fields.unreadable.append("Shares")
            shares.append(UNREADABLE_TEXT)

        # An overwritten or wrongly laid out session must not pass for a real one.
        implausible = (
            (dialect is not None and dialect not in KNOWN_DIALECTS)
            or (cipher_id is not None and not 0 <= cipher_id <= 4)
            or suid == 0
        )
        doubtful = [
            f"{name} {str(value)[:40]!r}"
            for name, value, good in (
                ("Server", server_addr, _is_ip_address),
                ("Auth", requested, _is_known_enum),
                ("Status", status, _is_known_enum),
            )
            if isinstance(value, str) and not good(value)
        ]
        if implausible or doubtful:
            notes[:] = [IMPLAUSIBLE_NOTE if implausible else DAMAGED_NOTE]
            if not implausible or not self._warned_implausible:
                self._warned_implausible = self._warned_implausible or implausible
                values = ", ".join(
                    f"{name} {'unreadable' if value is None else hex(value)}"
                    for name, value in (
                        ("dialect", dialect),
                        ("cipher", cipher_id),
                        ("SessionId", suid),
                    )
                )
                vollog.warning(
                    f"Session at {ses.vol.offset:#x} has implausible values "
                    f"({values}); the cifs ISF probably does not match this kernel"
                    if implausible
                    else f"Session at {ses.vol.offset:#x} has implausible values "
                    f"({', '.join(doubtful)}); it is probably damaged in this image"
                )
        note = fields.finish(f"Session at {ses.vol.offset:#x}")

        line = None
        if isinstance(session_id, str) and not implausible and not doubtful:
            line = uat_line(session_id, session_key, s2c, c2s)
            if not any(line.split(",")[1:]):
                line = None
        row = (
            session_id,
            server_addr,
            user,
            password,
            auth,
            status,
            ",".join(shares),
            renderers.UnreadableValue() if dialect is None else f"{dialect:#06x}",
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
                ("Server", str),
                ("User", str),
                ("Password", str),
                ("Auth", str),
                ("Status", str),
                ("Shares", str),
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
