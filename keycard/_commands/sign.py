from typing import Optional, cast

from ..constants import DerivationOption, DerivationSource, SigningAlgorithm
from ..exceptions import UnsupportedByAppletError
from ..parsing.keypath import KeyPath
from ..secure_channel import SecureChannelVersion


def arguments(
    digest: bytes,
    algorithm: SigningAlgorithm,
    tweak: Optional[bytes],
    version: SecureChannelVersion
) -> Optional[bytes]:
    """
    Check the digest, the algorithm and the tweak of a SIGN command.

    Args:
        digest: 32-byte hash to be signed.
        algorithm: ECDSA_SECP256K1 or SCHNORR_BIP340.
        tweak: 32 bytes the card adds to the private key before a Schnorr
            signature, e.g. a Taproot tweak, or None.
        version: The secure channel version of the card.

    Returns:
        Optional[bytes]: The tweak to send: for Schnorr the given one or
        32 zero bytes, an untweaked BIP-340 signature; for ECDSA None.

    Raises:
        NotImplementedError: If the algorithm is neither ECDSA_SECP256K1
            nor SCHNORR_BIP340.
        ValueError: If the digest or tweak is not 32 bytes, or a tweak is
            given for ECDSA.
        UnsupportedByAppletError: If a Schnorr signature is asked of a
            card before applet 4.0.
    """
    if algorithm not in (
        SigningAlgorithm.ECDSA_SECP256K1,
        SigningAlgorithm.SCHNORR_BIP340
    ):
        raise NotImplementedError(
            f"Signature algorithm {algorithm} not supported"
        )

    if len(digest) != 32:
        raise ValueError("Digest must be exactly 32 bytes")

    if algorithm == SigningAlgorithm.SCHNORR_BIP340:
        if tweak is None:
            tweak = bytes(32)
        if len(tweak) != 32:
            raise ValueError("Tweak must be exactly 32 bytes")
        # An older applet reads the tweak as path and signs with ECDSA.
        if version != SecureChannelVersion.V2:
            raise UnsupportedByAppletError(
                "Schnorr signatures need applet 4.0 or later")
    elif tweak is not None:
        raise ValueError("A tweak is only used with Schnorr signatures")
    return tweak


def request(
    digest: bytes,
    option: DerivationOption,
    path: Optional[str],
    tweak: Optional[bytes],
    version: SecureChannelVersion
) -> tuple[int, bytes]:
    """
    Build the P1 and the data of a SIGN command.

    Args:
        digest: 32-byte hash to be signed.
        option: CURRENT, DERIVE, DERIVE_AND_MAKE_CURRENT or PINLESS.
        path: BIP32-style string (e.g. "m/44'/60'/0'/0/0"), required for
            DERIVE and DERIVE_AND_MAKE_CURRENT; "m" is the master key. The
            source (master/parent/current) is inferred from its prefix;
            Secure Channel V2 takes paths from the master key only.
        tweak: The tweak from arguments, sent between the digest and the
            path.
        version: The secure channel version of the card.

    Returns:
        tuple[int, bytes]: P1, the option with the path's source, and the
        data.

    Raises:
        ValueError: If the option derives and the path is empty or
            invalid, or does not start at the master key on Secure Channel
            V2.
        TypeError: If the option derives and the path is not a string.
    """
    data = digest + (tweak or b'')
    source = DerivationSource.MASTER
    if option in (
        DerivationOption.DERIVE,
        DerivationOption.DERIVE_AND_MAKE_CURRENT
    ):
        # KeyPath raises TypeError for a path that is not a string.
        key_path = KeyPath(
            cast(str, path),
            from_master=version == SecureChannelVersion.V2)
        data += key_path.data
        source = key_path.source
    elif (
        option == DerivationOption.CURRENT and
        version == SecureChannelVersion.V2
    ):
        # 4.x has no current key; an empty path signs with the master key.
        option = DerivationOption.DERIVE
    return option | source, data
