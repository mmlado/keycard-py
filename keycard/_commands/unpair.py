from .. import constants
from ..card_interface import CardInterface
from .._preconditions import Need, requires


@requires(Need.SECURE_CHANNEL_V1, Need.PIN_VERIFIED)
def unpair(card: CardInterface, index: int) -> None:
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
