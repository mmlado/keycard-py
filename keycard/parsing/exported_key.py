from dataclasses import dataclass
from typing import Optional

from .tlv import Template


@dataclass
class ExportedKey:
    public_key: Optional[bytes] = None
    private_key: Optional[bytes] = None
    chain_code: Optional[bytes] = None

    @classmethod
    def parse(cls, data: bytes) -> 'ExportedKey':
        """
        Reads an EXPORT KEY reply: the 0xA1 keypair template.

        Raises:
            InvalidResponseError: If the reply is malformed or has no 0xA1
                template.
        """
        template = Template(data).template(0xA1)
        return cls(
            public_key=template.get(0x80),
            private_key=template.get(0x81),
            chain_code=template.get(0x82),
        )

    @property
    def is_extended(self) -> bool:
        return self.chain_code is not None

    @property
    def has_private(self) -> bool:
        return self.private_key is not None
