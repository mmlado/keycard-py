from .. import constants
from ..card_interface import CardInterface
from ..exceptions import APDUError, PUKBlockedError
from ..preconditions import require_secure_channel


@require_secure_channel
def unblock_pin(card: CardInterface, puk_and_pin: bytes | str) -> None:
    """
    Unblocks the user PIN using the provided PUK and sets a new PIN.

    A wrong PUK leaves the number of tries left in ``card.puk_tries_left``.

    Args:
        card: The card session object.
        puk_and_pin (bytes | str): Concatenation of PUK (12 digits) + new PIN
            (6 digits)

    Raises:
        ValueError: If the format is invalid.
        PUKBlockedError: If the PUK is blocked (no attempts remaining).
        APDUError: If the card returns an error; 63Cx for a wrong PUK.
    """
    if isinstance(puk_and_pin, str):
        if not puk_and_pin.isdigit():
            raise ValueError("PUK and PIN must be numeric digits.")
        puk_and_pin = puk_and_pin.encode("utf-8")

    if len(puk_and_pin) != 18:
        raise ValueError(
            "Data must be exactly 18 digits (12-digit PUK + 6-digit PIN).")

    try:
        card.send_secure_apdu(
            ins=constants.INS_UNBLOCK_PIN,
            data=puk_and_pin
        )
    except APDUError as e:
        if (e.sw & 0xFFF0) == constants.SW_WRONG_SECRET:
            card.puk_tries_left = e.sw & 0x000F
            if card.puk_tries_left == 0:
                raise PUKBlockedError(e.sw) from e
        raise

    card.pin_tries_left = None
    card.puk_tries_left = None
