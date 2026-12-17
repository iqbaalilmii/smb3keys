# SPDX-License-Identifier: BSD-2-Clause-Patent
# Copyright (c) 2026 Iqbal Ilmi (4Better)
# Donated under Volatility Foundation, Inc. Individual Contributor Licensing Agreement
#
# linux.smb3keys: list the SMB3 sessions of the Linux kernel SMB client (cifs.ko)
# in a memory image, with the keys needed to decrypt their traffic.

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


def _read_c_string(pointer: interfaces.objects.ObjectInterface, max_length: int = 256):
    """Read a NUL-terminated char* from kernel memory, or N/A if NULL/unreadable."""
    if not pointer or not pointer.is_readable():
        return renderers.NotAvailableValue()
    try:
        return utility.pointer_to_string(pointer, max_length)
    except exceptions.InvalidAddressException:
        return renderers.NotAvailableValue()


def _enum_name(value: interfaces.objects.ObjectInterface) -> str:
    """Name of an enum value from the ISF (e.g. SES_GOOD), or the raw number."""
    try:
        return value.description
    except ValueError:
        return f"unknown ({int(value)})"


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


# Longest session key we accept from cifs_ses.auth_key.len (NTLMSSP: 16 bytes,
# Kerberos: up to 32). Anything larger is treated as a smeared/garbage length.
MAX_SESSION_KEY_LEN = 64

AES256_SIGNING_NOTE = (
    "signing key derived with KDF L=256 (kernel generate_key); "
    "a Samba 4.19.5 server signs with L=128"
)


# MS-SMB2 Session.SessionKey is the first 16 bytes of the authentication key.
# Wireshark's smb2_seskey_list accepts at most 16 bytes in its Session Key field.
SESSION_KEY_LEN = 16
SMB311 = 0x0311


def _read_session_key(layer, ses) -> str:
    """cifs_ses.auth_key.response[0:auth_key.len] as hex, or N/A.

    NTLMSSP gives 16 bytes; Kerberos gives the GSS session key (32 bytes with
    aes256-cts-hmac-sha1-96).
    """
    length = int(ses.auth_key.len)
    pointer = ses.auth_key.response
    if not pointer or not 0 < length <= MAX_SESSION_KEY_LEN:
        return renderers.NotAvailableValue()
    try:
        return layer.read(int(pointer), length).hex()
    except exceptions.InvalidAddressException:
        return renderers.NotAvailableValue()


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
# tools/make_cifs_isf.sh names the input file cifs-<kernel release>.ko, and
# dwarf2json records that name in metadata.linux.types[].name.
ISF_SOURCE_NAME = re.compile(r"^cifs-(?P<release>\d+\.\d+[^/]*?)(?:\.debug)?\.ko$")
HOW_TO_BUILD_ISF = (
    "Build a matching ISF with: tools/make_cifs_isf.sh {release} <dwarf2json> <out_dir>"
)
IMPLAUSIBLE_NOTE = (
    "implausible values: the cifs ISF probably does not match this kernel"
)

UAT_FILE_NAME = "smb2_seskey_list"
TSHARK_ARGS_FILE_NAME = "tshark_args.txt"


def _member(obj: interfaces.objects.ObjectInterface, names: Tuple[str, ...]):
    """The first of several alternative member names that obj has."""
    for name in names:
        if obj.has_member(name):
            return getattr(obj, name)
    raise AttributeError(f"none of {', '.join(names)}")


def smb_session_key(auth_key, dialect: int, cipher_id: int):
    """The session key as the kernel reports it with CIFS_DUMP_FULL_KEY (smbinfo keys).

    Returns (key, note). For SMB 3.1.1 with AES-256-CCM/GCM the kernel derives the
    encryption keys from the whole authentication key (MS-SMB2 FullSessionKey);
    otherwise SMB uses its first 16 bytes (Session.SessionKey). Only Kerberos
    gives a key longer than 16 bytes.
    """
    if not isinstance(auth_key, str) or len(auth_key) <= 2 * SESSION_KEY_LEN:
        return auth_key, ""
    full_bytes = len(auth_key) // 2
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


class Smb3Keys(interfaces.plugins.PluginInterface):
    """Lists active SMB3 sessions of the Linux CIFS client (cifs.ko) and their keys."""

    _required_framework_version = (2, 0, 0)
    _version = (0, 9, 0)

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
        """Return the address of `wanted` in a kernel module's symbol table.

        module.get_symbol() stops after 4096 symbols (logged at debug level only),
        and cifs.ko has ~7000 (6950 in the public sample), so we walk
        module.get_symbols() ourselves without that limit.
        """
        layer = context.layers[module.vol.layer_name]
        for sym in module.get_symbols() or []:
            if sym.get_name() == wanted:
                return sym.st_value & layer.address_mask
        return None

    @staticmethod
    def key_length(
        cipher_id: int, field: interfaces.objects.ObjectInterface
    ) -> Optional[int]:
        """How many bytes of an encryption/decryption key field are real key material.

        The cipher decides the key size (16 bytes for AES-128-*, 32 for AES-256-*),
        and the struct field decides how much can be stored (32 bytes since v5.10,
        16 bytes before). Returns None when no encryption cipher was negotiated.
        """
        if cipher_id not in CIPHERS:
            return None
        wanted = CIPHERS[cipher_id][1]
        field_size = len(field)
        if wanted > field_size:
            vollog.warning(
                f"cipher {CIPHERS[cipher_id][0]} needs {wanted} key bytes but the "
                f"cifs_ses field holds only {field_size}; reporting {field_size}"
            )
            return field_size
        return wanted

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

    @staticmethod
    def isf_kernel_release(
        table: interfaces.symbols.SymbolTableInterface,
    ) -> Optional[str]:
        """Kernel release recorded in a cifs ISF built by make_cifs_isf.sh, or None."""
        metadata = table.metadata
        if metadata is None or not hasattr(metadata, "get_types_sources"):
            return None
        for source in metadata.get_types_sources():
            match = ISF_SOURCE_NAME.match((source or {}).get("name", ""))
            if match:
                return match.group("release")
        return None

    @staticmethod
    def missing_members(table: interfaces.symbols.SymbolTableInterface) -> List[str]:
        """'type.member' names the plugin needs but the ISF does not define."""
        missing = []
        for type_name, members in REQUIRED_MEMBERS.items():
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

    def check_cifs_isf(self, table, release: Optional[str]) -> Optional[str]:
        """Return an error message if the cifs ISF cannot be used, else None."""
        build_hint = HOW_TO_BUILD_ISF.format(release=release or "<kernel release>")
        missing = self.missing_members(table)
        isf_release = self.isf_kernel_release(table)
        if missing:
            names = f"{', '.join(missing[:5])}{' ...' if len(missing) > 5 else ''}"
            if release is not None and isf_release == release:
                # The ISF is the right one; this cifs.ko version just names a
                # member differently from every version the plugin knows.
                return (
                    f"The cifs ISF matches kernel {release}, but its cifs.ko lacks "
                    f"members this plugin reads: {names}. This cifs.ko version is "
                    "not supported yet; please report it with the kernel release."
                )
            return (
                f"--cifs-isf is not a usable cifs.ko ISF: missing {names}. {build_hint}"
            )
        if isf_release is None:
            vollog.warning(
                "The cifs ISF does not record which kernel it was built for, so it "
                "cannot be checked against this image. Results are checked for "
                f"plausibility only. {build_hint}"
            )
        elif release is not None and isf_release != release:
            return (
                f"The cifs ISF was built for kernel {isf_release}, but this memory "
                f"image runs kernel {release}. Struct layouts differ between kernel "
                f"builds, so the keys would be wrong. {build_hint}"
            )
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
        """Yield (TCP_Server_Info, cifs_ses, global_secflags) for every SMB session."""
        vmlinux = context.modules[kernel_module_name]

        cifs_mod = None
        for mod in linux_modules.Modules.list_modules(context, kernel_module_name):
            if mod.get_name() == "cifs":
                cifs_mod = mod
                break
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
            secflags = vmlinux.object(
                object_type="unsigned int", offset=secflags_addr, absolute=True
            )

        # cifs_tcp_ses_list is a plain list_head; use the kernel's list_head type (with extension).
        head = vmlinux.object(object_type="list_head", offset=head_addr, absolute=True)

        server_type = cifs_table + constants.BANG + "TCP_Server_Info"
        ses_type = cifs_table + constants.BANG + "cifs_ses"
        found = 0
        for server in head.to_list(server_type, "tcp_ses_list"):
            for ses in server.smb_ses_list.to_list(ses_type, "smb_ses_list"):
                found += 1
                yield server, ses, int(secflags)
        if not found:
            vollog.warning(
                "cifs.ko is loaded but has no SMB sessions (no active kernel SMB mounts)"
            )

    def _generator(self):
        kernel = self.context.modules[self.config["kernel"]]
        layer = self.context.layers[kernel.layer_name]

        cifs_table = intermed.IntermediateSymbolTable(
            context=self.context,
            config_path=interfaces.configuration.path_join(self.config_path, "cifs"),
            name=self.context.symbol_space.free_table_name("cifs"),
            isf_url=self.config["cifs_isf"],
            native_types=self.context.symbol_space[kernel.symbol_table_name].natives,
            class_types={"list_head": extensions.list_head},
        )
        self.context.symbol_space.append(cifs_table)

        release = self.kernel_release(self.context, self.config["kernel"])
        problem = self.check_cifs_isf(cifs_table, release)
        if problem:
            vollog.error(problem)
            return
        tcon_type = cifs_table.name + constants.BANG + "cifs_tcon"
        show_secrets = self.config.get("show-secrets", False)
        uat_lines = []
        warned_implausible = False

        for server, ses, secflags in self.list_sessions(
            self.context, self.config["kernel"], cifs_table.name
        ):
            try:
                cipher_id = int(server.cipher_type)
                session_id = int(ses.Suid).to_bytes(8, "little").hex()
                sign = layer.read(
                    ses.smb3signingkey.vol.offset, len(ses.smb3signingkey)
                )
                key_len = self.key_length(cipher_id, ses.smb3encryptionkey)
                if key_len is None:
                    # No encryption negotiated (or an unknown cipher id): there are
                    # no meaningful encryption/decryption keys to report.
                    cipher_name = f"none ({cipher_id:#x})"
                    c2s = s2c = renderers.NotApplicableValue()
                else:
                    cipher_name = CIPHERS[cipher_id][0]
                    c2s = layer.read(ses.smb3encryptionkey.vol.offset, key_len).hex()
                    s2c = layer.read(ses.smb3decryptionkey.vol.offset, key_len).hex()
                dialect = int(server.dialect)
                session_key, key_note = smb_session_key(
                    _read_session_key(layer, ses), dialect, cipher_id
                )
                note = "; ".join(
                    n
                    for n in (key_note, AES256_SIGNING_NOTE if key_len == 32 else "")
                    if n
                )
                if (
                    dialect not in KNOWN_DIALECTS
                    or not 0 <= cipher_id <= 4
                    or int(ses.Suid) == 0
                ):
                    note = IMPLAUSIBLE_NOTE
                    if not warned_implausible:
                        warned_implausible = True
                        vollog.warning(
                            f"Session at {ses.vol.offset:#x} has implausible values "
                            f"(dialect {dialect:#x}, cipher {cipher_id:#x}, SessionId "
                            f"{int(ses.Suid):#x}); the cifs ISF probably does not match "
                            "this kernel"
                        )
                server_addr = utility.array_to_string(ses.ip_addr)
                user = _read_c_string(ses.user_name)
                if not show_secrets:
                    password = "hidden"
                elif ses.has_member("password"):
                    # read at most 512 bytes; longer passwords are shown truncated
                    password = _read_c_string(ses.password, max_length=512)
                else:
                    password = renderers.NotAvailableValue()
                domain = _read_c_string(ses.domainName)
                if isinstance(domain, str) and domain and isinstance(user, str):
                    user = f"{domain}\\{user}"
                shares = ",".join(
                    utility.array_to_string(_member(tcon, TREE_NAME))
                    for tcon in ses.tcon_list.to_list(tcon_type, "tcon_list")
                )
            except exceptions.InvalidAddressException as excp:
                vollog.debug(
                    f"cifs_ses at {ses.vol.offset:#x} unreadable at {excp.invalid_address:#x}"
                )
                continue

            uat_lines.append(uat_line(session_id, session_key, s2c, c2s))
            yield (
                0,
                (
                    session_id,
                    server_addr,
                    user,
                    password,
                    _effective_sectype(server, ses, secflags),
                    _enum_name(_member(ses, SES_STATUS)),
                    shares,
                    f"{dialect:#06x}",
                    cipher_name,
                    session_key,
                    c2s,
                    s2c,
                    sign.hex(),
                    note,
                ),
            )

        if self.config.get("dump", False):
            self._write_key_files(uat_lines)

    def _write_key_files(self, uat_lines: List[str]) -> None:
        """Write the Wireshark key file and a ready-to-use tshark argument list."""
        if not uat_lines:
            vollog.warning("--dump: no SMB sessions found, no key files written")
            return
        with self.open(UAT_FILE_NAME) as handle:
            handle.write(("\n".join(uat_lines) + "\n").encode())
        args = " ".join(f'-o "uat:smb2_seskey_list:{line}"' for line in uat_lines)
        with self.open(TSHARK_ARGS_FILE_NAME) as handle:
            handle.write((args + "\n").encode())
        vollog.info(
            f"--dump: wrote {len(uat_lines)} session(s) to {UAT_FILE_NAME} "
            f"and {TSHARK_ARGS_FILE_NAME}"
        )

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
