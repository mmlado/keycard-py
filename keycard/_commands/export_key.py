from typing import Optional

from ..constants import DerivationOption, DerivationSource, KeyExportOption
from ..parsing.keypath import KeyPath
from ..secure_channel import SecureChannelVersion


def request(
    derivation_option: DerivationOption,
    export_option: KeyExportOption,
    keypath: Optional[str],
    make_current: bool,
    version: SecureChannelVersion
) -> tuple[int, bytes]:
    """
    Build the P1 and the data of an EXPORT KEY command.

    Args:
        derivation_option: e.g. DERIVE, CURRENT, DERIVE_AND_MAKE_CURRENT
        export_option: What to export, sent as P2
        keypath: BIP32-style string, or None if CURRENT. It says where it
            starts: "m/0" at the master key, "../0" at the parent of the
            current key, "./0" or "0" at the current key
        make_current: Whether to update the card's current path
        version: The secure channel version of the card

    Returns:
        tuple[int, bytes]: P1 and the data.

    Raises:
        ValueError: If no keypath is given unless CURRENT, the keypath is
            not a valid path, an extended public key is asked for without a
            path component, or the path does not start at the master key on
            Secure Channel V2.
        TypeError: If the keypath is not a string.
    """
    source = DerivationSource.MASTER
    if keypath is None:
        if derivation_option != DerivationOption.CURRENT:
            raise ValueError(
                "Keypath required unless using CURRENT derivation")
        data = b""
    else:
        key_path = KeyPath(keypath)
        data = key_path.data
        source = key_path.source

    if export_option == KeyExportOption.EXTENDED_PUBLIC and not data:
        raise ValueError(
            "An extended public key needs a path of at least one component")

    if (
        source != DerivationSource.MASTER
        and version == SecureChannelVersion.V2
    ):
        raise ValueError(
            "Applet 4.0 exports from the master key only; start at m")

    p1: int
    if make_current:
        p1 = DerivationOption.DERIVE_AND_MAKE_CURRENT
    else:
        p1 = derivation_option
    p1 |= source
    return p1, data
