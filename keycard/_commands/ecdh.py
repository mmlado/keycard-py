from typing import TYPE_CHECKING

from .. import constants
from ..constants import DerivationOption, DerivationSource
from ..crypto.ecdh import uncompressed_public_key
from ..exceptions import InvalidResponseError
from ..parsing.keypath import KeyPath
from .._preconditions import Need, requires

if TYPE_CHECKING:
    from ..keycard import KeyCard


@requires(Need.PIN_VERIFIED)
def ecdh(card: 'KeyCard', public_key: bytes, path: str) -> bytes:
    '''
    Computes an ECDH shared secret with the key at a path (applet 4.0).

    The result is the raw X coordinate of the shared point, not an
    encryption key; run it through the protocol's own KDF.

    Args:
        card: The card interface.
        public_key (bytes): The peer's public key: a 65-byte uncompressed
            point, a 33-byte compressed point or a 32-byte x-only key as
            Nostr uses. The card is sent the uncompressed point.
        path (str): Derivation path under "m/44'/1237'" (NIP-44) or
            "m/43'/60'/1581'" (EIP-1581), at least 5 levels deep. The card
            rejects any other path.

    Returns:
        bytes: The 32-byte X coordinate of the shared point.

    Raises:
        InvalidStateError: If the PIN is not verified or the card is not
            initialized.
        ValueError: If the public key is not a curve point in one of those
            encodings, or the path does not start at the master key.
        InvalidResponseError: If the card returns a different length.
        APDUError: If the card returns a failure status word.
    '''
    peer = uncompressed_public_key(public_key)

    key_path = KeyPath(path)
    if key_path.source != DerivationSource.MASTER:
        raise ValueError('ECDH keys derive from the master key; start at m')

    response = card.send_secure_apdu(
        ins=constants.INS_ECDH,
        p1=DerivationOption.DERIVE,
        data=peer + key_path.data
    )

    if len(response) != 32:
        raise InvalidResponseError(
            f'Expected a 32-byte shared secret, got {len(response)}')
    return response
