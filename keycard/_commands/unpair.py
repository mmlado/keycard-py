from typing import TYPE_CHECKING

from .. import constants
from .._preconditions import Need, requires

if TYPE_CHECKING:
    from ..keycard import KeyCard


@requires(Need.SECURE_CHANNEL_V1, Need.PIN_VERIFIED)
def unpair(card: 'KeyCard', index: int) -> None:
    '''
    Sends the UNPAIR command to remove a pairing index from the card.

    Args:
        card: The card interface.
        index (int): The pairing index (0–15) to unpair from the card.

    Raises:
        InvalidStateError: If the card does not use Secure Channel V1, the
            PIN is not verified, or the card is not initialized.
        APDUError: If the response status word indicates an error.
    '''
    card.send_secure_apdu(
        ins=constants.INS_UNPAIR,
        p1=index,
    )
