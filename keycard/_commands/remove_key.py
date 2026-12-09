from .. import constants
from ..card_interface import CardInterface
from .._preconditions import Need, requires


@requires(Need.PIN_VERIFIED)
def remove_key(card: CardInterface) -> None:
    '''
    Removes the key from the card, returning it to an uninitialized state.

    Raises:
        InvalidStateError: If the PIN is not verified or the card is not
            initialized.
    '''
    card.send_secure_apdu(ins=constants.INS_REMOVE_KEY)
