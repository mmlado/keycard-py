from .. import constants
from ..card_interface import CardInterface
from .._preconditions import Need, requires


@requires(Need.SELECTED)
def factory_reset(card: CardInterface) -> None:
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
