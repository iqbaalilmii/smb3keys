# PoC: linux.smb3keys -- list active SMB3 sessions of the Linux CIFS client and their keys.
# Spike for the 2026 Volatility Plugin Contest. Licensed under the Volatility Software License 1.0.
#
import logging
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
    "signing key in memory derived with KDF L=256 (kernel generate_key); "
    "does not match on-wire signatures"
)


def _read_session_key(layer, ses) -> str:
    """cifs_ses.auth_key.response[0:auth_key.len] as hex, or N/A."""
    length = int(ses.auth_key.len)
    pointer = ses.auth_key.response
    if not pointer or not 0 < length <= MAX_SESSION_KEY_LEN:
        return renderers.NotAvailableValue()
    try:
        return layer.read(int(pointer), length).hex()
    except exceptions.InvalidAddressException:
        return renderers.NotAvailableValue()


UAT_FILE_NAME = "smb2_seskey_list"
TSHARK_ARGS_FILE_NAME = "tshark_args.txt"


def uat_line(session_id: str, session_key, s2c, c2s) -> str:
    """One Wireshark 'SMB2 secret session keys' record: id,seskey,s2ckey,c2skey.

    Fields are bare hex (no quotes); an unknown field is left empty. The same
    text works as a line in the profile file and after "-o uat:smb2_seskey_list:".
    """
    fields = [session_id] + [
        v if isinstance(v, str) else "" for v in (session_key, s2c, c2s)
    ]
    return ",".join(fields)


class Smb3Keys(interfaces.plugins.PluginInterface):
    """Lists active SMB3 sessions of the Linux CIFS client (cifs.ko) and their keys."""

    _required_framework_version = (2, 29, 0)
    _version = (0, 6, 0)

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

        module.get_symbol() stops after 4096 symbols, and cifs.ko has ~7500,
        so we walk module.get_symbols() ourselves without that limit.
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
            vollog.info("cifs.ko is not loaded in this image")
            return

        head_addr = cls.find_module_symbol(context, cifs_mod, "cifs_tcp_ses_list")
        if head_addr is None:
            vollog.warning("cifs_tcp_ses_list not found in the cifs.ko symbol table")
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
        for server in head.to_list(server_type, "tcp_ses_list"):
            for ses in server.smb_ses_list.to_list(ses_type, "smb_ses_list"):
                yield server, ses, int(secflags)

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
        tcon_type = cifs_table.name + constants.BANG + "cifs_tcon"
        show_secrets = self.config.get("show-secrets", False)
        uat_lines = []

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
                session_key = _read_session_key(layer, ses)
                note = AES256_SIGNING_NOTE if key_len == 32 else ""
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
                    utility.array_to_string(tcon.tree_name)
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
                    _enum_name(ses.ses_status),
                    shares,
                    f"{int(server.dialect):#06x}",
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
