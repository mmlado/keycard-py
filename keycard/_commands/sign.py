from typing import TYPE_CHECKING, Optional

from .. import constants
from ..constants import DerivationOption, DerivationSource, SigningAlgorithm
from ..exceptions import UnsupportedByAppletError
from ..parsing.keypath import KeyPath
from ..parsing.signature_result import SignatureResult
from .._preconditions import Need, check
from ..secure_channel import SecureChannelVersion, channel_version

if TYPE_CHECKING:
    from ..keycard import KeyCard


def sign(
    card: 'KeyCard',
    digest: bytes,
    p1: DerivationOption = DerivationOption.CURRENT,
    p2: SigningAlgorithm = SigningAlgorithm.ECDSA_SECP256K1,
    derivation_path: Optional[str] = None,
    tweak: Optional[bytes] = None
) -> SignatureResult:
    """
    Sign a 32-byte digest using the specified key and signing algorithm.

    This command sends the SIGN APDU to the Keycard and parses the response,
    returning a structured `SignatureResult` object. The signature may be
    returned as a DER-encoded structure, a raw 65-byte format including
    the recovery ID, or an ECDSA template depending on card behavior.
    Schnorr signatures are 64 bytes, R.x || s, with no recovery ID.

    Preconditions:
        - The card must be initialized
        - A secure channel must be open, except for PINLESS, which is sent
          unencrypted when none is open
        - PIN must be verified (unless using PINLESS)
        - PINLESS and DERIVE_AND_MAKE_CURRENT need Secure Channel V1
        - A Schnorr signature needs applet 4.0 or later
        - The card checks that a key is loaded and, for PINLESS, that a
          PIN-less path is set

    Args:
        card (KeyCard): Active Keycard transport session.
        digest (bytes): 32-byte hash to be signed.
        p1 (DerivationOption): Key derivation option. One of:
            - CURRENT: Sign with the currently loaded key; on applet 4.0,
              which has no current key, with the master key
            - DERIVE: Derive key for signing without changing current
            - DERIVE_AND_MAKE_CURRENT: Derive and load for future use
            - PINLESS: Use the PIN-less path's key, without PIN or SC
            Applet 4.0 accepts only CURRENT and DERIVE from the master key.
        p2 (SigningAlgorithm): Signing algorithm. Defaults to
            ECDSA_SECP256K1. Applet 4.0 also supports SCHNORR_BIP340.
        derivation_path (Optional[str]): String-formatted BIP32 path
            (e.g. "m/44'/60'/0'/0/0"). Required if `p1` uses derivation;
            "m" is the master key. The source (master/parent/current) is
            inferred from the path prefix.
        tweak (Optional[bytes]): 32 bytes the card adds to the private key
            before a Schnorr signature, e.g. a Taproot tweak. Defaults to
            zeros, an untweaked BIP-340 signature. The returned public key
            is the untweaked one.

    Returns:
        SignatureResult: The signature, its algorithm, the public key and,
        for ECDSA, the recovery ID.

    Raises:
        ValueError: If the digest or tweak is not 32 bytes, a tweak is
            given for ECDSA, or the path is invalid.
        InvalidStateError: If a precondition above that is checked before
            sending is not met.
        InvalidResponseError: If the reply is malformed, holds another kind
            of signature than asked for, or gives no public key or recovery
            ID for the signature.
        APDUError: If the card returns an error (e.g., SW=0x6985).
    """
    if p1 == DerivationOption.PINLESS:
        check(card.state, Need.SECURE_CHANNEL_V1, 'PIN-less signing')
    elif p1 == DerivationOption.DERIVE_AND_MAKE_CURRENT:
        check(card.state, Need.SECURE_CHANNEL_V1, 'Making a key current')

    if p2 not in (
        SigningAlgorithm.ECDSA_SECP256K1,
        SigningAlgorithm.SCHNORR_BIP340
    ):
        raise NotImplementedError(
            f"Signature algorithm {p2} not supported"
        )

    if len(digest) != 32:
        raise ValueError("Digest must be exactly 32 bytes")

    if p2 == SigningAlgorithm.SCHNORR_BIP340:
        if tweak is None:
            tweak = bytes(32)
        if len(tweak) != 32:
            raise ValueError("Tweak must be exactly 32 bytes")
        # An older applet reads the tweak as path and signs with ECDSA.
        if channel_version(card.state.version) != SecureChannelVersion.V2:
            raise UnsupportedByAppletError(
                "Schnorr signatures need applet 4.0 or later")
    elif tweak is not None:
        raise ValueError("A tweak is only used with Schnorr signatures")

    if p1 != DerivationOption.PINLESS:
        check(card.state, Need.PIN_VERIFIED)
    check(card.state, Need.INITIALIZED)

    data = digest + (tweak or b'')
    source = DerivationSource.MASTER
    if p1 in (
        DerivationOption.DERIVE,
        DerivationOption.DERIVE_AND_MAKE_CURRENT
    ):
        if not derivation_path:
            raise ValueError("Derivation path cannot be empty")
        key_path = KeyPath(derivation_path)
        data += key_path.data
        source = key_path.source
    elif (
        p1 == DerivationOption.CURRENT and
        channel_version(card.state.version) == SecureChannelVersion.V2
    ):
        # 4.x has no current key; an empty path signs with the master key.
        p1 = DerivationOption.DERIVE

    if (
        p1 == DerivationOption.PINLESS and
        not card.state.is_secure_channel_open
    ):
        response = card.send_apdu(
            cla=constants.CLA_PROPRIETARY,
            ins=constants.INS_SIGN,
            p1=p1 | source,
            p2=p2,
            data=data
        )
    else:
        response = card.send_secure_apdu(
            ins=constants.INS_SIGN,
            p1=p1 | source,
            p2=p2,
            data=data
        )

    return SignatureResult.parse(response, digest, p2)
