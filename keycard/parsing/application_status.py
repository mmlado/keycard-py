from dataclasses import dataclass

from ..exceptions import InvalidResponseError
from .tlv import Template


@dataclass
class ApplicationStatus:
    """
    The application status from GET STATUS.

    Attributes:
        pin_retry_count (int): The PIN tries left.
        puk_retry_count (int): The PUK tries left.
        has_master_key (bool): Whether a key is loaded; whether the card is
            initialized is ``KeyCard.is_initialized``.
    """
    pin_retry_count: int
    puk_retry_count: int
    has_master_key: bool

    @classmethod
    def parse(cls, data: bytes) -> 'ApplicationStatus':
        """
        Reads a GET STATUS reply: the 0xA3 template.

        Raises:
            InvalidResponseError: If the reply is malformed, or the template
                does not hold two one-byte tries counts and a one-byte key
                flag.
        """
        template = Template(data).template(0xA3)
        tries = template.all(0x02, length=1)
        if len(tries) != 2:
            raise InvalidResponseError(
                f'Template 0xA3 has {len(tries)} tries counts, not 2')
        return cls(
            pin_retry_count=tries[0][0],
            puk_retry_count=tries[1][0],
            has_master_key=template.require(0x01, length=1) != b'\x00',
        )
