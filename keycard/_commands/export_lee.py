from typing import TYPE_CHECKING

from .. import constants
from ..constants import DerivationSource
from ..parsing.keypath import KeyPath
from ..parsing.lee_keys import LeeKeys
from .._preconditions import Need, requires

if TYPE_CHECKING:
    from ..keycard import KeyCard


@requires(Need.PIN_VERIFIED)
def export_lee(card: 'KeyCard', path: str = 'm') -> LeeKeys:
    '''
    Exports the LEE keys at a path (applet 4.0).

    The card must be in LEE mode, entered by loading a seed with
    LoadKeyType.LEE_SEED.

    Args:
        card: The card interface.
        path (str): Derivation path from the master key, e.g.
            "m/44'/60'". "m" exports the master keys.

    Returns:
        LeeKeys: ASK, NSK, VSK_D and VSK_Z, 32 bytes each.

    Raises:
        InvalidStateError: If the PIN is not verified or the card is not
            initialized.
        ValueError: If the path does not start at the master key.
        InvalidResponseError: If the reply is malformed, or a key is missing
            or not 32 bytes.
        APDUError: If the card returns a failure status word.
    '''
    key_path = KeyPath(path)
    if key_path.source != DerivationSource.MASTER:
        raise ValueError('LEE keys derive from the master key; start at m')

    response = card.send_secure_apdu(
        ins=constants.INS_EXPORT_LEE,
        data=key_path.data
    )

    return LeeKeys.parse(response)
