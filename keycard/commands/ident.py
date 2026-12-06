import os
from typing import Optional

from .. import constants
from ..card_interface import CardInterface
from ..exceptions import UnsupportedByAppletError
from ..parsing.identity import parse
from ..preconditions import Need, requires
from ..secure_channel import SecureChannelVersion, channel_version


@requires(Need.SELECTED)
def ident(card: CardInterface, challenge: Optional[bytes]) -> bytes:
    '''
    Sends a challenge to the card to receive a signed identity response,
    through the secure channel when one is open.

    Args:
        transport: An instance of the Transport class to communicate with
            the card.
        challenge (bytes): A challenge (nonce or data) to send to the card.
            If None, a random 32-byte challenge is generated.

    Returns:
        bytes: The public key extracted from the card's identity response.

    Raises:
        InvalidStateError: If the card is not selected, or the applet is 4.0
            or later, which has no such command.
        APDUError: If the response status word is not successful (0x9000).
    '''
    if channel_version(card.state.version) == SecureChannelVersion.V2:
        raise UnsupportedByAppletError(
            'Applet 4.0 and later have no IDENTIFY CARD: the identity is in '
            'KeyCard.identity_certificate after select(), and is checked '
            'when the secure channel opens')

    challenge = challenge or os.urandom(32)

    # With a channel open the applet reads IDENTIFY CARD as a secured command.
    response: bytes
    if card.state.is_secure_channel_open:
        response = card.send_secure_apdu(
            ins=constants.INS_IDENT,
            data=challenge
        )
    else:
        response = card.send_apdu(
            ins=constants.INS_IDENT,
            data=challenge
        )

    return parse(challenge, response)
