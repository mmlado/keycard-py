from typing import TYPE_CHECKING

from .. import constants
from ..exceptions import APDUError, PINBlockedError, WrongPINError
from .._preconditions import Need, requires

if TYPE_CHECKING:
    from ..keycard import KeyCard


@requires(Need.SECURE_CHANNEL)
def verify_pin(card: 'KeyCard', pin: str | bytes) -> bool:
    '''
    Verifies the user PIN with the card, through the secure channel.

    Args:
        card: The card interface.
        pin (str | bytes): The PIN to be verified.

    Returns:
        bool: True for a right PIN; a wrong one raises.

    Raises:
        InvalidStateError: If no secure channel is open or the card is not
            initialized.
        WrongPINError: If the PIN is wrong; ``tries_left`` is how many tries
            the card still allows.
        PINBlockedError: If the PIN has no tries left; it is a WrongPINError.
        APDUError: For other status word errors returned by the card.
    '''
    if not isinstance(pin, bytes):
        pin = pin.encode('ascii')

    try:
        card.send_secure_apdu(
            ins=constants.INS_VERIFY_PIN,
            data=pin
        )
    except APDUError as e:
        if (e.sw & 0xFFF0) != constants.SW_WRONG_SECRET:
            raise
        if (e.sw & 0x000F) == 0:
            raise PINBlockedError(e.sw) from e
        raise WrongPINError(e.sw) from e

    return True
