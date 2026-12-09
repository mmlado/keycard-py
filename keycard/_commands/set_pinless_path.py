from typing import TYPE_CHECKING

from ..constants import INS_SET_PINLESS_PATH, DerivationSource
from ..parsing.keypath import KeyPath
from .._preconditions import Need, requires

if TYPE_CHECKING:
    from ..keycard import KeyCard


@requires(Need.SECURE_CHANNEL_V1, Need.PIN_VERIFIED)
def set_pinless_path(card: 'KeyCard', path: str) -> None:
    """
    Set a PIN-less path on the card. Allows signing without PIN/auth if the
    current derived key matches this path.

    Args:
        card (KeyCard): The card interface.
        path (str): BIP-32-style path from the master key (e.g.,
                    "m/44'/60'/0'/0/0"). An empty string disables the
                    pinless path.

    Raises:
        InvalidStateError: If the card does not use Secure Channel V1, the
            PIN is not verified, or the card is not initialized.
        ValueError: if the path does not start at the master key
        APDUError: if the card rejects the input (invalid path)
    """
    keypath = b""
    if path:
        key_path = KeyPath(path)
        if key_path.source != DerivationSource.MASTER:
            raise ValueError("A PIN-less path is absolute; start at m")
        keypath = key_path.data
    card.send_secure_apdu(
        ins=INS_SET_PINLESS_PATH,
        data=keypath
    )
