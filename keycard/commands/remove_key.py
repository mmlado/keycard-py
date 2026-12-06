from ..card_interface import CardInterface
from ..preconditions import Need, requires


@requires(Need.PIN_VERIFIED)
def remove_key(card: CardInterface) -> None:
    '''
    Removes the key from the card, returning it to an uninitialized state.

    '''
    card.send_secure_apdu(ins=0xD3)
