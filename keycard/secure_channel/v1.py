from hashlib import sha512
from os import urandom
from typing import Optional

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from .. import constants
from ..apdu import APDUResponse, command, response_data
from ..crypto.ecdh import ecdh_shared_secret, generate_key_pair
from ..exceptions import APDUError, InvalidResponseError, InvalidStateError
from ..pairing import Pairing
from ..transport import CardTransport
from .base import SecureChannelVersion

BLOCK_SIZE = 16
SALT_SIZE = 32
CHALLENGE_SIZE = 32
MAX_COMMAND_DATA = (255 - BLOCK_SIZE) // BLOCK_SIZE * BLOCK_SIZE - 1
STATUS_WORD_PADDING = b'\x80' + bytes(BLOCK_SIZE - 3)


def _pad(data: bytes) -> bytes:
    """ISO/IEC 9797-1 padding method 2 (0x80, then zeros)."""
    return data + b'\x80' + bytes(BLOCK_SIZE - 1 - len(data) % BLOCK_SIZE)


def _unpad(data: bytes) -> bytes:
    stripped = data.rstrip(b'\x00')
    zeros = len(data) - len(stripped)
    if not stripped.endswith(b'\x80') or zeros >= BLOCK_SIZE:
        raise ValueError("Invalid ISO7816 padding")
    return stripped[:-1]


def _cbc(key: bytes, iv: bytes, data: bytes, decrypt: bool = False) -> bytes:
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    context = cipher.decryptor() if decrypt else cipher.encryptor()
    return context.update(data) + context.finalize()


def cbc_encrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    """
    Pads and encrypts data with AES-CBC.

    Returns:
        bytes: The ciphertext.
    """
    return _cbc(key, iv, _pad(data))


def cbc_decrypt(key: bytes, iv: bytes, data: bytes) -> bytes:
    """
    Decrypts AES-CBC data and removes the padding.

    Raises:
        ValueError: If the padding is invalid.
    """
    return _unpad(_cbc(key, iv, data, decrypt=True))


def cbc_mac(key: bytes, data: bytes) -> bytes:
    """
    AES-CBC-MAC with a zero IV over block-aligned data.

    Returns:
        bytes: The 16-byte MAC.

    Raises:
        ValueError: If the data is not a multiple of the block size.
    """
    if len(data) % BLOCK_SIZE:
        raise ValueError("CBC-MAC data must be a multiple of 16 bytes")
    return _cbc(key, bytes(BLOCK_SIZE), data)[-BLOCK_SIZE:]


def one_shot_encrypt(card_public_key: bytes, plaintext: bytes) -> bytes:
    """
    Encrypts data once to the card's public key, as Secure Channel V1 INIT
    requires: an ephemeral ECDH key, then AES-CBC under the shared secret.

    Returns:
        bytes: Ephemeral public key length and key, IV, then ciphertext.
    """
    ephemeral_key, ephemeral_public_key = generate_key_pair()
    shared_secret = ecdh_shared_secret(ephemeral_key, card_public_key)
    iv = urandom(BLOCK_SIZE)
    return (
        bytes([len(ephemeral_public_key)])
        + ephemeral_public_key
        + iv
        + cbc_encrypt(shared_secret, iv, plaintext)
    )


class SecureChannelV1:
    """
    Secure Channel V1 (applet 3.x): AES-CBC encryption with AES-CBC-MAC,
    keyed from a pairing.
    """

    def __init__(self, enc_key: bytes, mac_key: bytes, iv: bytes) -> None:
        """
        Builds an open channel.

        Args:
            enc_key (bytes): The AES encryption key for the session.
            mac_key (bytes): The AES MAC key for the session.
            iv (bytes): The IV the next command is encrypted with.
        """
        self._enc_key = enc_key
        self._mac_key = mac_key
        self._iv = iv
        self._previous_iv: Optional[bytes] = None
        self._open = True

    @classmethod
    def from_handshake(
        cls,
        shared_secret: bytes,
        pairing_key: bytes,
        salt: bytes,
        seed_iv: bytes
    ) -> "SecureChannelV1":
        """
        Derives the session keys from the handshake.

        Args:
            shared_secret (bytes): The shared secret used for key derivation.
            pairing_key (bytes): The pairing key used for key derivation.
            salt (bytes): The salt value used in the key derivation process.
            seed_iv (bytes): The initialization vector (IV) to seed the
                session.

        Returns:
            SecureChannelV1: An open channel.
        """
        digest = sha512(shared_secret + pairing_key + salt).digest()
        return cls(digest[:32], digest[32:], seed_iv)

    @classmethod
    def open(
        cls,
        transport: CardTransport,
        pairing: Pairing,
        card_public_key: bytes
    ) -> "SecureChannelV1":
        """
        Runs the handshake: OPEN SECURE CHANNEL, then MUTUALLY AUTHENTICATE
        through the new channel.

        Args:
            transport (CardTransport): The link to the selected card.
            pairing (Pairing): The card's pairing slot and key.
            card_public_key (bytes): The public key the card reported on
                SELECT.

        Returns:
            SecureChannelV1: An open channel.

        Raises:
            APDUError: If the card returns a failure status word.
            InvalidResponseError: If a reply has the wrong length or does
                not verify.
            ValueError: If the card public key is not a valid point.
        """
        ephemeral_key, ephemeral_public_key = generate_key_pair()
        response = response_data(transport.send_apdu(command(
            constants.CLA_PROPRIETARY, constants.INS_OPEN_SECURE_CHANNEL,
            pairing.slot, 0x00, ephemeral_public_key)))
        if len(response) != SALT_SIZE + BLOCK_SIZE:
            raise InvalidResponseError(
                'OPEN SECURE CHANNEL response is not 48 bytes')
        shared_secret = ecdh_shared_secret(ephemeral_key, card_public_key)
        channel = cls.from_handshake(
            shared_secret, pairing.key,
            response[:SALT_SIZE], response[SALT_SIZE:])

        challenge_response = channel.unwrap(transport.send_apdu(channel.wrap(
            constants.INS_MUTUALLY_AUTHENTICATE, 0x00, 0x00,
            urandom(CHALLENGE_SIZE))))
        if len(challenge_response) != CHALLENGE_SIZE:
            raise InvalidResponseError(
                'Response to MUTUALLY AUTHENTICATE is not 32 bytes')
        return channel

    @property
    def version(self) -> SecureChannelVersion:
        return SecureChannelVersion.V1

    @property
    def is_open(self) -> bool:
        return self._open

    def close(self) -> None:
        self._open = False

    def wrap(self, ins: int, p1: int, p2: int, data: bytes) -> bytes:
        """
        Protects a command for sending.

        Returns:
            bytes: The complete command APDU.

        Raises:
            InvalidStateError: If the channel is closed.
            ValueError: If the data is longer than 223 bytes; the channel
                stays as it was.
        """
        if not self._open:
            raise InvalidStateError('Secure channel is closed')

        if len(data) > MAX_COMMAND_DATA:
            raise ValueError(
                f'Command too long for Secure Channel V1: {len(data)} '
                f'bytes, maximum {MAX_COMMAND_DATA}')

        cla = constants.CLA_PROPRIETARY
        encrypted = cbc_encrypt(self._enc_key, self._iv, data)
        lc = BLOCK_SIZE + len(encrypted)
        mac_input = bytes([cla, ins, p1, p2, lc]) + bytes(11) + encrypted

        self._previous_iv = self._iv
        self._iv = cbc_mac(self._mac_key, mac_input)

        return command(cla, ins, p1, p2, self._iv + encrypted)

    def unwrap(self, response: APDUResponse) -> bytes:
        """
        Verifies and decrypts a response.

        Returns:
            bytes: The response data.

        Raises:
            APDUError: If the card returned a failure status word.
            InvalidStateError: If the channel is closed.
            InvalidResponseError: If the response is too short or not a
                whole number of blocks, its MAC does not verify, its data
                has no valid padding or it has no status word; the channel
                is closed.
        """
        if response.status_word != constants.SW_SUCCESS:
            raise APDUError(response.status_word)

        if not self._open:
            raise InvalidStateError('Secure channel is closed')

        if len(response.data) < 18:
            self.close()
            raise InvalidResponseError('Secure channel response is too short')

        received_mac = response.data[:BLOCK_SIZE]
        encrypted = response.data[BLOCK_SIZE:]
        if len(encrypted) % BLOCK_SIZE:
            self.close()
            raise InvalidResponseError(
                'Secure channel response is not a whole number of blocks')

        # The card MACs only the low byte; a full response is 256 bytes.
        lr = len(response.data) & 0xFF
        mac_input = bytes([lr]) + bytes(15) + encrypted
        if received_mac != cbc_mac(self._mac_key, mac_input):
            self.close()
            raise InvalidResponseError(
                'Secure channel response failed authentication')

        iv = self._iv
        if self._previous_iv is not None and len(encrypted) == BLOCK_SIZE:
            # 3.x rejects an unknown INS before taking the command MAC as IV.
            stale = _cbc(
                self._enc_key, self._previous_iv, encrypted, decrypt=True)
            if stale[2:] == STATUS_WORD_PADDING:
                iv = self._previous_iv

        try:
            plaintext = cbc_decrypt(self._enc_key, iv, encrypted)
        except ValueError as e:
            self.close()
            raise InvalidResponseError(
                'Secure channel response has no valid padding') from e

        self._iv = received_mac

        if len(plaintext) < 2:
            self.close()
            raise InvalidResponseError(
                'Secure channel response has no status word')

        sw = int.from_bytes(plaintext[-2:], "big")
        if sw != constants.SW_SUCCESS:
            raise APDUError(sw)

        return plaintext[:-2]
