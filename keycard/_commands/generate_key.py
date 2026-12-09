from typing import TYPE_CHECKING

from .. import constants
from .._preconditions import Need, requires

if TYPE_CHECKING:
    from ..keycard import KeyCard


@requires(Need.SECURE_CHANNEL, Need.PIN_VERIFIED)
def generate_key(card: 'KeyCard') -> bytes:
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
