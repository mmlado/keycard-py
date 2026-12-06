from .. import constants
from ..card_interface import CardInterface
from ..exceptions import APDUError, PINBlockedError
from ..preconditions import require_secure_channel


@require_secure_channel
def verify_pin(card: CardInterface, pin: str | bytes) -> bool:
    '''
    Verifies the user PIN with the card, through the secure channel.

    A wrong PIN leaves the number of tries left in ``card.pin_tries_left``,
    and a right one sets it to None.

    Args:
        card: The card interface.
        pin (str | bytes): The PIN to be verified.

    Returns:
        bool: True if the PIN is correct, False if incorrect but still allowed.

    Raises:
        InvalidStateError: If no secure channel is open.
        PINBlockedError: If the PIN is blocked (no attempts remaining).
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
        card.pin_tries_left = e.sw & 0x000F
        if card.pin_tries_left == 0:
            raise PINBlockedError(e.sw) from e
        return False

    card.pin_tries_left = None
    return True
