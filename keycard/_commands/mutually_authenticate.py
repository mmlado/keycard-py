import os
from .. import constants
from .._preconditions import Need, requires
from typing import TYPE_CHECKING, Optional

if TYPE_CHECKING:
    from ..keycard import KeyCard


@requires(Need.SECURE_CHANNEL_V1, Need.SECURE_CHANNEL)
def mutually_authenticate(
    card: 'KeyCard',
    client_challenge: Optional[bytes] = None
) -> None:
    '''
    Performs mutual authentication between the client and the Keycard.

    The card will respond with a cryptographic challenge. The secure
    session will verify the response. If the response is not exactly
    32 bytes, or if the response has an unexpected status word, the
    function raises an error.

    Args:
        card (KeyCard): The card.
        client_challenge (bytes, optional): Optional challenge bytes.
            If not provided, a random 32-byte value will be generated.

    Raises:
        InvalidStateError: If the card does not use Secure Channel V1, no
            secure channel is open, or the card is not initialized.
        APDUError: If the response status word is not 0x9000.
        ValueError: If the decrypted response is not exactly 32 bytes.
    '''
    client_challenge = client_challenge or os.urandom(32)

    response: bytes = card.send_secure_apdu(
        ins=constants.INS_MUTUALLY_AUTHENTICATE,
        data=client_challenge
    )

    if len(response) != 32:
        raise ValueError(
            'Response to MUTUALLY AUTHENTICATE is not 32 bytes')
