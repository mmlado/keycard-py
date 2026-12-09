from typing import TYPE_CHECKING

from .. import constants
from .._preconditions import Need, check
from ..crypto.generate_pairing_token import generate_pairing_token

if TYPE_CHECKING:
    from ..keycard import KeyCard


def change_secret(
    card: 'KeyCard',
    new_value: bytes | str,
    pin_type: constants.PinType
) -> None:
    """
    Changes the specified secret (PIN, PUK, PAIRING) or secret on the card.

    Args:
        card: The card session object.
        new_value (bytes | str): The new PIN/PUK/secret.
        pin_type (PinType): Type of PIN (USER, PUK, or PAIRING)

    Raises:
        InvalidStateError: If the PIN is not verified, the card is not
            initialized, or the pairing secret is to change on a card that
            does not use Secure Channel V1.
        ValueError: If input format is invalid.
        APDUError: If the card returns an error status word.
    """
    if pin_type == constants.PinType.PAIRING:
        check(card.state, Need.SECURE_CHANNEL_V1, 'A pairing secret')
    check(card.state, Need.PIN_VERIFIED)

    if pin_type == constants.PinType.PAIRING:
        if isinstance(new_value, str):
            new_value = generate_pairing_token(new_value)
        elif len(new_value) != 32:
            raise ValueError("Pairing secret must be 32 bytes.")
    elif isinstance(new_value, str):
        new_value = new_value.encode("utf-8")

    if pin_type == constants.PinType.USER and len(new_value) != 6:
        raise ValueError("User PIN must be exactly 6 digits.")
    elif pin_type == constants.PinType.PUK and len(new_value) != 12:
        raise ValueError("PUK must be exactly 12 digits.")

    card.send_secure_apdu(
        ins=constants.INS_CHANGE_SECRET,
        p1=pin_type.value,
        data=new_value
    )
