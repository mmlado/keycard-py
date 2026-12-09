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


def puk_and_pin(puk: str | bytes, new_pin: str | bytes) -> bytes:
    '''
    Returns the UNBLOCK PIN data: the PUK followed by the new PIN.

    Args:
        puk: The PUK (12 digits).
        new_pin: The new PIN (6 digits).

    Raises:
        ValueError: If the PUK or PIN holds anything but digits, or the two
            are not 18 digits together.
    '''
    if isinstance(puk, str):
        puk = puk.encode('utf-8')
    if isinstance(new_pin, str):
        new_pin = new_pin.encode('utf-8')
    data = puk + new_pin

    if not data.isdigit():
        raise ValueError('PUK and PIN must be numeric digits.')

    if len(data) != 18:
        raise ValueError(
            'Data must be exactly 18 digits (12-digit PUK + 6-digit PIN).')

    return data


def new_secret(pin_type: constants.PinType, value: str | bytes) -> bytes:
    '''
    Returns the CHANGE SECRET data for a secret of this type.

    Args:
        pin_type: The secret to change: USER, PUK or PAIRING.
        value: The new secret; a pairing passphrase is converted to the
            32-byte pairing secret.

    Raises:
        ValueError: If a PIN is not 6 bytes, a PUK not 12 bytes, or a
            pairing secret given as bytes not 32 bytes.
    '''
    if pin_type == constants.PinType.PAIRING:
        if isinstance(value, str):
            value = generate_pairing_token(value)
        elif len(value) != 32:
            raise ValueError('Pairing secret must be 32 bytes.')
    elif isinstance(value, str):
        value = value.encode('utf-8')

    if pin_type == constants.PinType.USER and len(value) != 6:
        raise ValueError('User PIN must be exactly 6 digits.')
    elif pin_type == constants.PinType.PUK and len(value) != 12:
        raise ValueError('PUK must be exactly 12 digits.')

    return value
