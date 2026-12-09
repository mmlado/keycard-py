from typing import TYPE_CHECKING

from .. import constants
from .._preconditions import Need, requires

if TYPE_CHECKING:
    from ..keycard import KeyCard


@requires(Need.PIN_VERIFIED)
def remove_key(card: 'KeyCard') -> None:
    '''
    Removes the key from the card, returning it to an uninitialized state.

    Raises:
        InvalidStateError: If the PIN is not verified or the card is not
            initialized.
    '''
    card.send_secure_apdu(ins=constants.INS_REMOVE_KEY)
