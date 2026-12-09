from .. import constants
from ..card_interface import CardInterface
from .._preconditions import Need, requires


@requires(Need.SECURE_CHANNEL, Need.PIN_VERIFIED)
def generate_key(card: CardInterface) -> bytes:
    '''
    Generates a new key on the card and returns the key UID.

    Args:
        card: The card interface.

    Returns:
        bytes: Key UID (SHA-256 of the public key)

    Raises:
        InvalidStateError: If no secure channel is open, the PIN is not
            verified, or the card is not initialized.
        APDUError: If the response status word is not 0x9000
    '''
    return card.send_secure_apdu(
        ins=constants.INS_GENERATE_KEY
    )
