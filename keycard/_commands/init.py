from typing import Optional

from . import credentials
from ..crypto.generate_pairing_token import generate_pairing_token
from ..exceptions import NotSelectedError
from ..secure_channel import SecureChannelVersion
from ..secure_channel.v1 import one_shot_encrypt

DEFAULT_PIN_RETRIES = 3
DEFAULT_PUK_RETRIES = 5
PIN_RETRIES_RANGE = range(2, 11)
# Applet 4.x takes up to 10 and then fails with 6F00 on more than 6.
PIN_RETRIES_RANGE_V2 = range(2, 7)
PUK_RETRIES_RANGE = range(3, 13)
MAX_DATA_SIZE = 255


def init_data(
    version: SecureChannelVersion,
    pin: str,
    puk: str,
    pairing_secret: Optional[str | bytes] = None,
    pin_retries: Optional[int] = None,
    puk_retries: Optional[int] = None,
    alt_pin: Optional[str] = None,
    card_public_key: Optional[bytes] = None
) -> bytes:
    '''
    Builds the INIT data the way the card's secure channel version takes it.

    Secure Channel V1 (3.x) cards take the pairing secret and the
    credentials encrypted once to the card's public key, sent plain.
    Secure Channel V2 (4.x) cards take no pairing secret and the
    credentials as they are, sent inside the secure channel.

    Args:
        version: The card's secure channel version.
        pin: The PIN, a string of 6 digits.
        puk: The PUK, a string of 12 digits.
        pairing_secret: A 32-byte secret or a passphrase (V1 only).
        pin_retries: PIN attempts, 2 to 10 on Secure Channel V1 and 2 to 6
            on V2 (default 3).
        puk_retries: PUK attempts, 3 to 12 (default 5).
        alt_pin: Optional Alternate PIN, a string of 6 digits.
        card_public_key: The public key the card reported on SELECT (V1
            only).

    Returns:
        bytes: The INIT command data.

    Raises:
        NotSelectedError: If a Secure Channel V1 card reported no public
            key.
        TypeError: If the PIN, the PUK or the Alternate PIN is not a string.
        ValueError: If the pairing secret is missing on V1, given on V2, the
            PIN or Alternate PIN is not 6 ASCII digits, the PUK not 12, a
            parameter is out of range, or the V1 data does not fit one APDU.
    '''
    if version == SecureChannelVersion.V2:
        if pairing_secret is not None:
            raise ValueError(
                'Secure Channel V2 cards do not use a pairing secret')
        return _credentials(
            pin, puk, b'', pin_retries, puk_retries, alt_pin,
            PIN_RETRIES_RANGE_V2)

    if pairing_secret is None:
        raise ValueError('Secure Channel V1 cards need a pairing secret')
    if not isinstance(pairing_secret, bytes):
        pairing_secret = generate_pairing_token(pairing_secret)
    plaintext = _credentials(
        pin, puk, pairing_secret, pin_retries, puk_retries, alt_pin,
        PIN_RETRIES_RANGE)

    if card_public_key is None:
        raise NotSelectedError('Card not selected or missing public key')
    data = one_shot_encrypt(card_public_key, plaintext)
    if len(data) > MAX_DATA_SIZE:
        raise ValueError('Data too long for single APDU')
    return data


def _credentials(
    pin: str,
    puk: str,
    pairing_secret: bytes,
    pin_retries: Optional[int],
    puk_retries: Optional[int],
    alt_pin: Optional[str],
    pin_retries_range: range
) -> bytes:
    data = credentials.pin(pin) + credentials.puk(puk) + pairing_secret
    if pin_retries is None and puk_retries is None and alt_pin is None:
        return data

    pin_retries = pin_retries or DEFAULT_PIN_RETRIES
    puk_retries = puk_retries or DEFAULT_PUK_RETRIES
    if pin_retries not in pin_retries_range:
        raise ValueError(
            f'pin_retries must be between {pin_retries_range.start} and '
            f'{pin_retries_range.stop - 1}')
    if puk_retries not in PUK_RETRIES_RANGE:
        raise ValueError('puk_retries must be between 3 and 12')
    data += bytes([pin_retries, puk_retries])

    if alt_pin is not None:
        data += credentials.pin(alt_pin, 'Alternate PIN')
    return data
