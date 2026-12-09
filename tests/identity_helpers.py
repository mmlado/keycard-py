from dataclasses import dataclass

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import Prehashed

from keycard.constants import TEST_CA_PUBLIC_KEY
from keycard.ident_applet import create_identity

# Public test key used by upstream tools (keycard-cli load-ident --test).
TEST_CA_PRIVATE_KEY = int(
    'a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2', 16)

__all__ = [
    'CardIdentity', 'TEST_CA_PUBLIC_KEY', 'ber_length', 'ident_response',
    'make_card_identity',
]


@dataclass
class CardIdentity:
    """A simulated card identity: Identity Key plus its certificate."""
    private_key: ec.EllipticCurvePrivateKey
    certificate: bytes

    def sign_digest(self, digest: bytes) -> bytes:
        return self.private_key.sign(
            digest, ec.ECDSA(Prehashed(hashes.SHA256())))


def make_card_identity(
    ca_private_key: int = TEST_CA_PRIVATE_KEY
) -> CardIdentity:
    certificate, private_key = create_identity(
        ca_private_key.to_bytes(32, 'big'))
    return CardIdentity(
        ec.derive_private_key(
            int.from_bytes(private_key, 'big'), ec.SECP256K1()),
        certificate)


def ber_length(length: int) -> bytes:
    return bytes([length]) if length < 0x80 else bytes([0x81, length])


def ident_response(certificate: bytes, signature_der: bytes) -> bytes:
    signature = signature_der[2:]
    inner = (
        b'\x8A' + ber_length(len(certificate)) + certificate
        + b'\x30' + ber_length(len(signature)) + signature
    )
    return b'\xA0' + ber_length(len(inner)) + inner
