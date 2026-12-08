from dataclasses import dataclass

from .tlv import Template


@dataclass
class LeeKeys:
    ask: bytes
    nsk: bytes
    vsk_d: bytes
    vsk_z: bytes

    @classmethod
    def parse(cls, data: bytes) -> 'LeeKeys':
        """
        Reads an EXPORT LEE reply: the 0xA1 template with the four keys.

        Raises:
            InvalidResponseError: If the reply is malformed, or a key is
                missing or not 32 bytes.
        """
        template = Template(data).template(0xA1)
        return cls(
            ask=template.require(0x84, length=32),
            nsk=template.require(0x83, length=32),
            vsk_d=template.require(0x85, length=32),
            vsk_z=template.require(0x86, length=32),
        )
