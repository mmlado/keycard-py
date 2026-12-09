from typing import TYPE_CHECKING

from .. import constants
from .._preconditions import Need, requires

if TYPE_CHECKING:
    from ..keycard import KeyCard


@requires(Need.SELECTED)
def factory_reset(card: 'KeyCard') -> None:
    '''
    Sends the FACTORY_RESET command to the card.

    Raises:
        InvalidStateError: If the card is not selected.
    '''
    card.send_apdu(
        ins=constants.INS_FACTORY_RESET,
        p1=0xAA,
        p2=0x55
    )
