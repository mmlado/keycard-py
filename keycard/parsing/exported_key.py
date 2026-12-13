from dataclasses import dataclass
from typing import Optional

from ..constants import KeyExportOption
from .tlv import Template

_PUBLIC_KEY, _PRIVATE_KEY, _CHAIN_CODE = 0x80, 0x81, 0x82
_LENGTHS = {_PUBLIC_KEY: 65, _PRIVATE_KEY: 32, _CHAIN_CODE: 32}
_GUARANTEED = {
    KeyExportOption.PUBLIC_ONLY: (_PUBLIC_KEY,),
    KeyExportOption.EXTENDED_PUBLIC: (_PUBLIC_KEY, _CHAIN_CODE),
    KeyExportOption.PRIVATE_AND_PUBLIC: (_PRIVATE_KEY,),
}


@dataclass
class ExportedKey:
    """
    The keys of an EXPORT KEY reply.

    The export asked for decides which fields are filled: PUBLIC_ONLY the
    public key, EXTENDED_PUBLIC the public key and the chain code, and
    PRIVATE_AND_PUBLIC the private key only, as the card sends no public
    key with it. A field the export does not fill is None, unless the reply
    holds it anyway.
    """

    public_key: Optional[bytes] = None
    private_key: Optional[bytes] = None
    chain_code: Optional[bytes] = None

    @classmethod
    def parse(
        cls,
        data: bytes,
        export_option: KeyExportOption
    ) -> 'ExportedKey':
        """
        Reads an EXPORT KEY reply: the 0xA1 keypair template.

        Args:
            data (bytes): The reply.
            export_option (KeyExportOption): The export asked for.

        Raises:
            InvalidResponseError: If the reply is malformed, has no 0xA1
                template, lacks a field the export fills, or holds a public
                key that is not 65 bytes or a private key or chain code
                that is not 32.
        """
        template = Template(data).template(0xA1)
        for tag in _GUARANTEED[export_option]:
            template.require(tag, _LENGTHS[tag])
        return cls(
            public_key=template.get(_PUBLIC_KEY, _LENGTHS[_PUBLIC_KEY]),
            private_key=template.get(_PRIVATE_KEY, _LENGTHS[_PRIVATE_KEY]),
            chain_code=template.get(_CHAIN_CODE, _LENGTHS[_CHAIN_CODE]),
        )

    @property
    def is_extended(self) -> bool:
        return self.chain_code is not None

    @property
    def has_private(self) -> bool:
        return self.private_key is not None
