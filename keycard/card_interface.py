from typing import Optional, Protocol, runtime_checkable

from .apdu import APDUResponse
from .card_state import CardState


@runtime_checkable
class CardInterface(Protocol):
    '''
    Abstract base class representing a Keycard interface for command functions.
    '''
    ca_public_keys: list[bytes]
    trusted_identity_keys: list[bytes]

    @property
    def state(self) -> CardState: ...

    def open_secure_channel(self) -> None: ...

    def send_raw_apdu(self, apdu: bytes) -> APDUResponse: ...

    def send_apdu(
        self,
        ins: int,
        p1: int = 0x00,
        p2: int = 0x00,
        data: bytes = b'',
        cla: Optional[int] = None
    ) -> bytes: ...

    def send_secure_apdu(
        self,
        ins: int,
        p1: int = 0x00,
        p2: int = 0x00,
        data: bytes = b''
    ) -> bytes: ...
