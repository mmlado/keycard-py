from typing import TYPE_CHECKING, Optional

from ber_tlv.tlv import Tlv
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PublicFormat,
)

from .. import constants
from .._preconditions import Need, requires

if TYPE_CHECKING:
    from ..keycard import KeyCard

KEY_SIZE = 32
SEED_TYPES = (constants.LoadKeyType.BIP39_SEED, constants.LoadKeyType.LEE_SEED)


def _public_key(private_key: bytes) -> bytes:
    key = ec.derive_private_key(
        int.from_bytes(private_key, 'big'), ec.SECP256K1())
    return key.public_key().public_bytes(
        Encoding.X962, PublicFormat.UncompressedPoint)


def _key_template(
    key_type: constants.LoadKeyType,
    public_key: Optional[bytes],
    private_key: Optional[bytes],
    chain_code: Optional[bytes]
) -> bytes:
    if private_key is None:
        raise ValueError("Private key (tag 0x81) is required")
    if len(private_key) != KEY_SIZE:
        raise ValueError("Private key must be 32 bytes")
    # The card goes by the chain code, not by the key type.
    if key_type == constants.LoadKeyType.EXTENDED_ECC:
        if chain_code is None:
            raise ValueError("Key type EXTENDED_ECC needs a chain code")
        if len(chain_code) != KEY_SIZE:
            raise ValueError("Chain code must be 32 bytes")
    elif chain_code is not None:
        raise ValueError("A chain code needs key type EXTENDED_ECC")
    # The card stores the public key as given.
    if public_key is not None and public_key != _public_key(private_key):
        raise ValueError("Public key does not belong to the private key")

    elements: list[tuple[int, bytes]] = []
    if public_key is not None:
        elements.append((0x80, public_key))
    elements.append((0x81, private_key))
    if chain_code is not None:
        elements.append((0x82, chain_code))
    return bytes(Tlv.build([(0xA1, elements)]))


@requires(Need.PIN_VERIFIED)
def load_key(
    card: 'KeyCard',
    key_type: constants.LoadKeyType,
    public_key: Optional[bytes] = None,
    private_key: Optional[bytes] = None,
    chain_code: Optional[bytes] = None,
    bip39_seed: Optional[bytes] = None
) -> bytes:
    """
    Load a key into the card for signing purposes.

    Args:
        card: The card interface.
        key_type: Key type
        public_key: Optional 65-byte ECC public key of the private key
            (tag 0x80).
        private_key: 32-byte ECC private key (tag 0x81), for key_type ECC
            and EXTENDED_ECC.
        chain_code: 32-byte chain code (tag 0x82), for key_type EXTENDED_ECC
            only, which needs it.
        bip39_seed: 16 to 64-byte binary seed (only for key_type BIP39_SEED,
            or LEE_SEED to also derive the LEE keys on applet 4.0).

    Returns:
        UID of the loaded key (SHA-256 of public key).

    Raises:
        InvalidStateError: If the PIN is not verified or the card is not
            initialized.
        ValueError: If an argument does not fit the key type or has the
            wrong length, or the public key is not the private key's.
    """
    if key_type in SEED_TYPES:
        if (public_key, private_key, chain_code) != (None, None, None):
            raise ValueError("A seed key type takes only a seed")
        if bip39_seed is None or not 16 <= len(bip39_seed) <= 64:
            raise ValueError("Seed must be 16 to 64 bytes")
        data = bip39_seed
    else:
        if bip39_seed is not None:
            raise ValueError("A seed needs key type BIP39_SEED or LEE_SEED")
        data = _key_template(key_type, public_key, private_key, chain_code)

    # The card looks for a chain code right after the private key, where a
    # template without one leaves a byte of the encrypted command: send one.
    if key_type == constants.LoadKeyType.ECC:
        data += b'\x00'

    response = card.send_secure_apdu(
        ins=constants.INS_LOAD_KEY,
        p1=key_type,
        data=data
    )

    return response
