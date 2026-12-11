from hashlib import sha256
from os import urandom

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESCCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .. import constants
from ..apdu import APDUResponse, command, response_data
from ..crypto.ecdh import ecdh_shared_secret, generate_key_pair
from ..exceptions import APDUError, InvalidResponseError, InvalidStateError
from ..parsing.certificate import IdentityCertificate
from ..transport import CardTransport
from .base import SecureChannelVersion

PROTOCOL_LABEL = b'sc_v2_ccm'
NONCE_SIZE = 13
TAG_SIZE = 8
COMMAND_HEADER_LENGTH = 5
MAX_COMMAND_PLAINTEXT = 247
SW_SECURE_CHANNEL_FAILURE = 0x6982
SALT_SIZE = 32
PUBLIC_KEY_SIZE = 65


def transcript_digest(
    salt: bytes,
    client_public_key: bytes,
    card_public_key: bytes
) -> bytes:
    """
    SHA-256 of the handshake transcript the card signs.

    Returns:
        bytes: SHA-256("sc_v2_ccm" || salt || client key || card key).
    """
    return sha256(
        PROTOCOL_LABEL + salt + client_public_key + card_public_key
    ).digest()


class SecureChannelV2:
    """
    Secure Channel V2 (applet 4.x): AES-128-CCM with keys from an ECDHE
    handshake authenticated by the card's Identity Key.
    """

    def __init__(self, key_h2c: bytes, key_c2h: bytes) -> None:
        self._h2c = AESCCM(key_h2c, tag_length=TAG_SIZE)
        self._c2h = AESCCM(key_c2h, tag_length=TAG_SIZE)
        self._counter = 0
        self._open = True

    @classmethod
    def from_handshake(cls, salt: bytes, shared_x: bytes) -> 'SecureChannelV2':
        """
        Derives the session keys from the handshake.

        Args:
            salt (bytes): The 32-byte HKDF salt sent by the client.
            shared_x (bytes): X coordinate of the ECDH shared point.

        Returns:
            SecureChannelV2: An open channel.
        """
        okm = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            info=PROTOCOL_LABEL,
        ).derive(shared_x)
        return cls(okm[:16], okm[16:])

    @classmethod
    def open(
        cls,
        transport: CardTransport,
        identity_certificate: bytes,
        ca_public_keys: list[bytes],
        trusted_identity_keys: list[bytes]
    ) -> 'SecureChannelV2':
        """
        Checks the card's Identity Certificate, then runs the handshake:
        OPEN SECURE CHANNEL, verified by the card's signature over the
        transcript.

        Args:
            transport (CardTransport): The link to the selected card.
            identity_certificate (bytes): The Identity Certificate the card
                reported on SELECT.
            ca_public_keys (list[bytes]): Keycard CA public keys trusted to
                sign Identity Certificates.
            trusted_identity_keys (list[bytes]): Card Identity Keys trusted
                even without a certificate from a trusted CA.

        Returns:
            SecureChannelV2: An open channel.

        Raises:
            InvalidResponseError: If the certificate is malformed, the reply
                is too short, the card's signature does not verify or the
                card's public key is not a valid point.
            UntrustedCardError: If the card is not trusted; nothing is sent.
            APDUError: If the card returns a failure status word.
        """
        certificate = IdentityCertificate.parse(identity_certificate)
        certificate.check_trust(ca_public_keys, trusted_identity_keys)

        salt = urandom(SALT_SIZE)
        ephemeral_key, client_public_key = generate_key_pair()
        response = response_data(transport.send_apdu(command(
            constants.CLA_PROPRIETARY, constants.INS_OPEN_SECURE_CHANNEL,
            0x00, 0x00, salt + client_public_key)))
        if len(response) <= PUBLIC_KEY_SIZE:
            raise InvalidResponseError(
                'OPEN SECURE CHANNEL response too short')
        card_public_key = response[:PUBLIC_KEY_SIZE]

        certificate.verify(
            transcript_digest(salt, client_public_key, card_public_key),
            response[PUBLIC_KEY_SIZE:]
        )
        try:
            shared_x = ecdh_shared_secret(ephemeral_key, card_public_key)
        except ValueError as e:
            raise InvalidResponseError(
                "Card's ephemeral public key is not a valid point") from e
        return cls.from_handshake(salt, shared_x)

    @property
    def version(self) -> SecureChannelVersion:
        return SecureChannelVersion.V2

    @property
    def is_open(self) -> bool:
        return self._open

    def close(self) -> None:
        self._open = False

    def _nonce(self) -> bytes:
        return self._counter.to_bytes(NONCE_SIZE, 'big')

    def wrap(self, ins: int, p1: int, p2: int, data: bytes) -> bytes:
        """
        Encrypts a command as a SECURED APDU.

        Returns:
            bytes: The complete SECURED APDU.

        Raises:
            InvalidStateError: If the channel is closed.
            ValueError: If the command is too long for the channel.
        """
        if not self._open:
            raise InvalidStateError('Secure channel is closed')

        inner_length = COMMAND_HEADER_LENGTH + len(data)
        if inner_length > MAX_COMMAND_PLAINTEXT:
            raise ValueError(
                f'Command too long for Secure Channel V2: {inner_length} '
                f'bytes, maximum {MAX_COMMAND_PLAINTEXT}')

        inner = command(constants.CLA_PROPRIETARY, ins, p1, p2, data)

        payload = self._h2c.encrypt(self._nonce(), inner, None)
        return command(
            constants.CLA_PROPRIETARY, constants.INS_SECURED_APDU,
            0x00, 0x00, payload)

    def unwrap(self, response: APDUResponse) -> bytes:
        """
        Verifies and decrypts a SECURED APDU response.

        Returns:
            bytes: The response data.

        Raises:
            APDUError: If the card returned a failure status word. A failure
                of the channel itself also closes it.
            InvalidResponseError: If the response does not verify; the
                channel is closed.
        """
        if response.status_word != constants.SW_SUCCESS:
            self.close()
            raise APDUError(response.status_word)

        try:
            plaintext = self._c2h.decrypt(
                self._nonce(), response.data, None)
        except InvalidTag as e:
            self.close()
            raise InvalidResponseError(
                'Secure channel response failed authentication') from e

        self._counter += 1

        if len(plaintext) < 2:
            self.close()
            raise InvalidResponseError(
                'Secure channel response has no status word')

        sw = int.from_bytes(plaintext[-2:], 'big')
        if sw != constants.SW_SUCCESS:
            raise APDUError(sw)
        return plaintext[:-2]
