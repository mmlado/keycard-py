from typing import TYPE_CHECKING

from .. import constants
from ..exceptions import APDUError, PUKBlockedError, WrongPUKError
from .._preconditions import Need, requires

if TYPE_CHECKING:
    from ..keycard import KeyCard


@requires(Need.SECURE_CHANNEL)
def unblock_pin(card: 'KeyCard', puk_and_pin: bytes | str) -> None:
    """
    Unblocks the user PIN using the provided PUK and sets a new PIN.

    Args:
        card: The card session object.
        puk_and_pin (bytes | str): Concatenation of PUK (12 digits) + new PIN
            (6 digits)

    Raises:
        InvalidStateError: If no secure channel is open or the card is not
            initialized.
        ValueError: If the format is invalid.
        WrongPUKError: If the PUK is wrong; ``tries_left`` is how many tries
            the card still allows.
        PUKBlockedError: If the PUK has no tries left; it is a WrongPUKError.
        APDUError: If the card returns another error, such as 6985 while the
            PIN is not blocked.
    """
    if isinstance(puk_and_pin, str):
        puk_and_pin = puk_and_pin.encode("utf-8")
    if not puk_and_pin.isdigit():
        raise ValueError("PUK and PIN must be numeric digits.")

    if len(puk_and_pin) != 18:
        raise ValueError(
            "Data must be exactly 18 digits (12-digit PUK + 6-digit PIN).")

    try:
        card.send_secure_apdu(
            ins=constants.INS_UNBLOCK_PIN,
            data=puk_and_pin
        )
    except APDUError as e:
        if (e.sw & 0xFFF0) != constants.SW_WRONG_SECRET:
            raise
        if (e.sw & 0x000F) == 0:
            raise PUKBlockedError(e.sw) from e
        raise WrongPUKError(e.sw) from e
