from typing import Optional

from .. import constants
from ..constants import DerivationOption, DerivationSource, SigningAlgorithm
from ..card_interface import CardInterface
from ..exceptions import InvalidResponseError, UnsupportedByAppletError
from ..parsing import tlv
from ..parsing.keypath import KeyPath
from ..parsing.signature_result import SignatureResult
from ..preconditions import Need, check
from ..secure_channel import SecureChannelVersion, channel_version


def _ecdsa_integers(sequence: bytes) -> tuple[int, int]:
    # The applet writes n - S into the 32 bytes S had, so a small one keeps
    # leading zeros, which DER forbids; read the fields as plain numbers.
    integers = tlv.parse_tlv(sequence).get(0x02, [])
    if (
        len(integers) != 2
        or sum(len(value) + 2 for value in integers) != len(sequence)
        or any(not value or value[0] & 0x80 for value in integers)
    ):
        raise ValueError(
            "Expected two non-negative INTEGER fields in an ECDSA signature")
    r, s = (int.from_bytes(value, "big") for value in integers)
    return r, s


def sign(
    card: CardInterface,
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
        card (CardInterface): Active Keycard transport session.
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
        SignatureResult: Parsed signature result, including the signature
        (DER or raw), algorithm, and optional recovery ID or public key.

    Raises:
        ValueError: If the digest or tweak is not 32 bytes, a tweak is
            given for ECDSA, the path is invalid, or a raw signature's
            recovery ID gives no public key.
        InvalidStateError: If a precondition above that is checked before
            sending is not met.
        InvalidResponseError: If the card answers a Schnorr request with
            another kind of signature.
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

    if response.startswith(b'\xA0'):
        outer = tlv.parse_tlv(response)
        inner = tlv.parse_tlv(outer[0xA0][0])
        pub = inner.get(0x80, [None])[0]

        if p2 == SigningAlgorithm.SCHNORR_BIP340 and 0x88 not in inner:
            raise InvalidResponseError(
                "Card answered a Schnorr request without a Schnorr signature")
        if 0x88 in inner:
            raw = inner[0x88][0]
            if len(raw) != 64:
                raise ValueError("Expected 64-byte Schnorr signature (R.x||s)")
            return SignatureResult(
                algo=p2,
                digest=digest,
                r=int.from_bytes(raw[:32], "big"),
                s=int.from_bytes(raw[32:], "big"),
                public_key=pub
            )

        r, s = _ecdsa_integers(inner[0x30][0])
        return SignatureResult(
            algo=p2,
            digest=digest,
            r=r,
            s=s,
            public_key=pub
        )
    elif response.startswith(b'\x80'):
        outer = tlv.parse_tlv(response)
        raw = outer[0x80][0]
        if len(raw) != 65:
            raise ValueError("Expected 65-byte raw signature (r||s||recId)")
        return SignatureResult(
            algo=p2,
            digest=digest,
            r=int.from_bytes(raw[:32], "big"),
            s=int.from_bytes(raw[32:64], "big"),
            recovery_id=int(raw[64])
        )

    raise ValueError("Unexpected SIGN response format")
