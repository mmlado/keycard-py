from typing import Optional

from ecdsa import SECP256k1, SigningKey, util

from keycard.apdu import APDUResponse
from keycard.transport import CardTransport


def tlv(tag: int, value: bytes) -> bytes:
    length = bytes([len(value)]) if len(value) < 0x80 else bytes(
        [0x81, len(value)])
    return bytes([tag]) + length + value


def ecdsa_signature(
    key: SigningKey, digest: bytes, nonce: int
) -> tuple[int, int, int]:
    """r, s and the recovery ID, which is the y parity of nonce * G."""
    r, s = util.sigdecode_string(
        key.sign_digest(digest, k=nonce, sigencode=util.sigencode_string),
        SECP256k1.order)
    return r, s, (SECP256k1.generator * nonce).y() % 2


SIGNER = SigningKey.from_secret_exponent(0x5eed, curve=SECP256k1)
SIGNER_PUBLIC_KEY = b'\x04' + SIGNER.get_verifying_key().to_string()
# Nonces whose R has an even and an odd y.
RECOVERY_NONCES = [(0, 5), (1, 6)]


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
