from .. import constants
from ..crypto.generate_pairing_token import generate_pairing_token
from ..exceptions import APDUError


def wrong_secret(
    error: APDUError,
    wrong: type[APDUError],
    blocked: type[APDUError],
) -> APDUError:
    '''
    Maps a 63Cx status word to a wrong or blocked secret error.

    Args:
        error: The error the card answered with.
        wrong: The error for a wrong secret with tries left.
        blocked: The error for a secret with no tries left.

    Returns:
        APDUError: ``blocked`` for 63C0, ``wrong`` for another 63Cx, and
            ``error`` itself for any other status word.
    '''
    if (error.sw & 0xFFF0) != constants.SW_WRONG_SECRET:
        return error
    if (error.sw & 0x000F) == 0:
        return blocked(error.sw)
    return wrong(error.sw)


PIN_LENGTH = 6
PUK_LENGTH = 12
PAIRING_SECRET_LENGTH = 32


def pin(value: object, name: str = 'PIN') -> bytes:
    '''
    Returns a PIN or Alternate PIN as the bytes the card takes.

    Args:
        value: The PIN, a string of 6 ASCII digits.
        name: What the errors call it: 'PIN' or 'Alternate PIN'.

    Raises:
        TypeError: If the PIN is not a string.
        ValueError: If the PIN is not 6 ASCII digits.
    '''
    return _digits(value, PIN_LENGTH, name)


def puk(value: object) -> bytes:
    '''
    Returns a PUK as the bytes the card takes.

    Args:
        value: The PUK, a string of 12 ASCII digits.

    Raises:
        TypeError: If the PUK is not a string.
        ValueError: If the PUK is not 12 ASCII digits.
    '''
    return _digits(value, PUK_LENGTH, 'PUK')


def pairing_secret(value: str | bytes) -> bytes:
    '''
    Returns a pairing secret as the 32 bytes the card takes.

    Args:
        value: The pairing secret: 32 bytes, or a passphrase converted to
            them.

    Raises:
        ValueError: If the pairing secret is bytes but not 32 of them.
    '''
    if isinstance(value, str):
        return generate_pairing_token(value)
    if len(value) != PAIRING_SECRET_LENGTH:
        raise ValueError(
            f'Pairing secret must be {PAIRING_SECRET_LENGTH} bytes')
    return value


def _digits(value: object, length: int, name: str) -> bytes:
    if not isinstance(value, str):
        raise TypeError(f'{name} must be a string')
    # str.isdigit alone accepts digits of other scripts.
    if len(value) != length or not (value.isascii() and value.isdigit()):
        raise ValueError(f'{name} must be {length} digits')
    return value.encode('ascii')


def puk_and_pin(puk_value: str, new_pin: str) -> bytes:
    '''
    Returns the UNBLOCK PIN data: the PUK followed by the new PIN.

    The card checks only that the two together are 18 digits.

    Args:
        puk_value: The PUK, a string of 12 ASCII digits.
        new_pin: The new PIN, a string of 6 ASCII digits.

    Raises:
        TypeError: If the PUK or the PIN is not a string.
        ValueError: If the PUK is not 12 ASCII digits or the PIN not 6.
    '''
    return puk(puk_value) + pin(new_pin)


def new_secret(pin_type: constants.PinType, value: str | bytes) -> bytes:
    '''
    Returns the CHANGE SECRET data for a secret of this type.

    Args:
        pin_type: The secret to change: USER, PUK or PAIRING.
        value: The new secret; a PIN or PUK is a string, and a pairing
            secret is 32 bytes or a passphrase converted to them.

    Raises:
        TypeError: If a PIN or PUK is not a string.
        ValueError: If a PIN is not 6 ASCII digits, a PUK not 12, or a
            pairing secret given as bytes not 32 bytes.
    '''
    if pin_type == constants.PinType.USER:
        return pin(value)
    if pin_type == constants.PinType.PUK:
        return puk(value)
    return pairing_secret(value)
