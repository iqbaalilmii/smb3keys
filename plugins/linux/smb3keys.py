# PoC: linux.smb3keys -- list active SMB3 sessions of the Linux CIFS client and their keys.
# Spike for the 2026 Volatility Plugin Contest. Licensed under the Volatility Software License 1.0.
#
import logging
from typing import Iterator, List, Optional, Tuple

from volatility3.framework import constants, exceptions, interfaces, renderers
from volatility3.framework.configuration import requirements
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


class Smb3Keys(interfaces.plugins.PluginInterface):
    """Lists active SMB3 sessions of the Linux CIFS client (cifs.ko) and their keys."""

    _required_framework_version = (2, 29, 0)
    _version = (0, 2, 0)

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
        Tuple[interfaces.objects.ObjectInterface, interfaces.objects.ObjectInterface]
    ]:
        """Yield (TCP_Server_Info, cifs_ses) for every SMB session of cifs.ko."""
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

        # cifs_tcp_ses_list is a plain list_head; use the kernel's list_head type (with extension).
        head = vmlinux.object(object_type="list_head", offset=head_addr, absolute=True)

        server_type = cifs_table + constants.BANG + "TCP_Server_Info"
        ses_type = cifs_table + constants.BANG + "cifs_ses"
        for server in head.to_list(server_type, "tcp_ses_list"):
            for ses in server.smb_ses_list.to_list(ses_type, "smb_ses_list"):
                yield server, ses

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

        for server, ses in self.list_sessions(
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
            except exceptions.InvalidAddressException as excp:
                vollog.debug(
                    f"cifs_ses at {ses.vol.offset:#x} unreadable at {excp.invalid_address:#x}"
                )
                continue

            yield (
                0,
                (
                    session_id,
                    f"{int(server.dialect):#06x}",
                    cipher_name,
                    c2s,
                    s2c,
                    sign.hex(),
                ),
            )

    def run(self):
        return renderers.TreeGrid(
            [
                ("SessionId(LE)", str),
                ("Dialect", str),
                ("Cipher", str),
                ("C2S key", str),
                ("S2C key", str),
                ("Signing key", str),
            ],
            self._generator(),
        )
