from typing import Optional

from keycard.apdu import APDUResponse
from keycard.transport import CardTransport


def tlv(tag: int, value: bytes) -> bytes:
    length = bytes([len(value)]) if len(value) < 0x80 else bytes(
        [0x81, len(value)])
    return bytes([tag]) + length + value


class FailingOnce:
    """A transport that raises its error once and keeps what it sends."""

    def __init__(self, card: CardTransport) -> None:
        self.card = card
        self.error: Optional[BaseException] = None
        self.apdus: list[bytes] = []

    @property
    def sent(self) -> int:
        return len(self.apdus)

    def connect(self) -> None:
        self.card.connect()

    def disconnect(self) -> None:
        self.card.disconnect()

    def send_apdu(self, apdu: bytes) -> APDUResponse:
        if self.error is not None:
            error, self.error = self.error, None
            raise error
        self.apdus.append(apdu)
        return self.card.send_apdu(apdu)
