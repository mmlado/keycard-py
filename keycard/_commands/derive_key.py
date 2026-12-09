from typing import TYPE_CHECKING

from ..constants import INS_DERIVE_KEY
from ..parsing.keypath import KeyPath
from .._preconditions import Need, requires

if TYPE_CHECKING:
    from ..keycard import KeyCard


@requires(Need.SECURE_CHANNEL_V1, Need.PIN_VERIFIED)
def derive_key(card: 'KeyCard', path: str) -> None:
    """
    Set the derivation path for subsequent SIGN and EXPORT KEY commands.

    Args:
        card (KeyCard): The card interface.
        path (str): BIP-32-style path (e.g., "m/44'/60'/0'/0/0") or
                    "../0/1" (parent) or "./0" (current). "m" makes the
                    master key current.

    Raises:
        InvalidStateError: If the card does not use Secure Channel V1, the
            PIN is not verified, or the card is not initialized.
        APDUError: if the derivation fails or the format is invalid.
    """
    keypath = KeyPath(path)
    card.send_secure_apdu(
        ins=INS_DERIVE_KEY,
        p1=keypath.source,
        data=keypath.data
    )
