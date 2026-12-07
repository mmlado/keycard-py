from hashlib import sha256
from typing import Optional

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import (
    Prehashed,
    decode_dss_signature,
)
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PublicFormat,
)
from ecdsa import SECP256k1, VerifyingKey

from . import constants
from .exceptions import APDUError
from .parsing.certificate import CERTIFICATE_LENGTH
from .transport import CardTransport, Transport

IDENTITY_KEY_LENGTH = 32


def _private_key(private_key: bytes) -> ec.EllipticCurvePrivateKey:
    return ec.derive_private_key(
        int.from_bytes(private_key, 'big'), ec.SECP256K1())


def _compressed(private_key: ec.EllipticCurvePrivateKey) -> bytes:
    return private_key.public_key().public_bytes(
        Encoding.X962, PublicFormat.CompressedPoint)


def create_identity(ca_private_key: bytes) -> tuple[bytes, bytes]:
    '''
    Makes a new Identity Key and its Identity Certificate, signed by a
    Keycard CA.

    Args:
        ca_private_key (bytes): The 32-byte private key of the Keycard CA.

    Returns:
        tuple[bytes, bytes]: The 98-byte certificate and the 32-byte private
            key of the Identity Key, as ``IdentApplet.store`` takes them.
    '''
    ca = _private_key(ca_private_key)
    identity = ec.generate_private_key(ec.SECP256K1())
    identity_public_key = _compressed(identity)
    digest = sha256(identity_public_key).digest()

    r, s = decode_dss_signature(
        ca.sign(digest, ec.ECDSA(Prehashed(hashes.SHA256()))))
    # Match keycard-go, which produces low-S signatures.
    s = min(s, SECP256k1.order - s)
    signature = r.to_bytes(32, 'big') + s.to_bytes(32, 'big')
    candidates = VerifyingKey.from_public_key_recovery_with_digest(
        signature, digest, SECP256k1)
    recovery_id = [
        key.to_string('compressed') for key in candidates
    ].index(_compressed(ca))

    return (
        identity_public_key + signature + bytes([recovery_id]),
        identity.private_numbers().private_value.to_bytes(
            IDENTITY_KEY_LENGTH, 'big'),
    )


class IdentApplet:
    '''
    The Ident applet, which holds the Identity Certificate of a card. Applet
    4.0 and later answer nothing, SELECT included, until it holds one.

    Selecting it deselects the Keycard applet on the same card: a KeyCard
    that was in use needs ``select()`` again.
    '''

    def __init__(self, transport: Optional[CardTransport] = None) -> None:
        '''
        Args:
            transport (CardTransport): Used for APDU communication. Defaults
                to a PC/SC Transport on the first reader.
        '''
        self.transport: CardTransport = (
            Transport() if transport is None else transport)

    def select(self) -> Optional[bytes]:
        '''
        Selects the Ident applet.

        Returns:
            bytes: The 98-byte Identity Certificate, or None if the card has
                none yet.

        Raises:
            APDUError: If the card returns a failure status word.
        '''
        return self._send(
            constants.CLAISO7816, constants.INS_SELECT, 0x04,
            constants.IDENT_AID) or None

    def store(self, certificate: bytes, private_key: bytes) -> None:
        '''
        Stores an Identity Certificate and the private key of its Identity
        Key in the selected Ident applet. A card takes them once: the applet
        refuses to replace them.

        Args:
            certificate (bytes): The 98-byte Identity Certificate.
            private_key (bytes): The 32-byte private key of the Identity Key
                that the certificate names.

        Raises:
            ValueError: If a length is wrong, or the private key is not the
                one of the Identity Key in the certificate.
            APDUError: If the card returns a failure status word, as it does
                when it holds a certificate.
        '''
        if (
            len(certificate) != CERTIFICATE_LENGTH
            or len(private_key) != IDENTITY_KEY_LENGTH
        ):
            raise ValueError(
                'An Identity Certificate is 98 bytes and its private key 32')
        # The card stores a mismatch as it is, and for good.
        if _compressed(_private_key(private_key)) != certificate[:33]:
            raise ValueError(
                'The private key is not the Identity Key of the certificate')

        self._send(
            constants.CLA_PROPRIETARY, constants.INS_STORE_DATA, 0x00,
            bytes(certificate) + bytes(private_key))

    def _send(self, cla: int, ins: int, p1: int, data: bytes) -> bytes:
        response = self.transport.send_apdu(
            bytes([cla, ins, p1, 0x00, len(data)]) + data)
        if response.status_word != constants.SW_SUCCESS:
            raise APDUError(response.status_word)
        return bytes(response.data)
