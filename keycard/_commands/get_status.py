from typing import TYPE_CHECKING, Literal, overload

from .. import constants
from ..parsing.application_status import ApplicationStatus
from .._preconditions import Need, check

if TYPE_CHECKING:
    from ..keycard import KeyCard


@overload
def get_status(
    card: 'KeyCard', key_path: Literal[False] = False
) -> ApplicationStatus: ...


@overload
def get_status(card: 'KeyCard', key_path: Literal[True]) -> list[int]: ...


@overload
def get_status(
    card: 'KeyCard', key_path: bool = False
) -> ApplicationStatus | list[int]: ...


def get_status(
    card: 'KeyCard',
    key_path: bool = False
) -> ApplicationStatus | list[int]:
    '''
    Query the application status or key path from the Keycard.

    Args:
        card: The card interface.
        key_path (bool): If True, returns the current key path.
            If False (default), returns application status.

    Returns:
        If key_path is False:
            ApplicationStatus: The tries left and whether a key is loaded.

        If key_path is True:
            List of 32-bit integers representing the current key path.

    Raises:
        InvalidStateError: If no secure channel is open, the card is not
            initialized, or the key path is asked of a card that does not use
            Secure Channel V1.
        APDUError: If the response status word is not 0x9000.
        InvalidResponseError: If the application status reply is malformed.
    '''
    if key_path:
        check(card.state, Need.SECURE_CHANNEL_V1, 'The current key path')
    check(card.state, Need.SECURE_CHANNEL)

    response: bytes = card.send_secure_apdu(
        ins=constants.INS_GET_STATUS,
        p1=0x01 if key_path else 0x00,
    )

    if key_path:
        return [
            int.from_bytes(response[i:i+4], 'big')
            for i in range(0, len(response), 4)
        ]

    return ApplicationStatus.parse(response)
