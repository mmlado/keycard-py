from typing import Optional, Union

from .. import constants
from ..card_interface import CardInterface
from ..constants import DerivationOption, KeyExportOption, DerivationSource
from ..parsing import tlv
from ..parsing.exported_key import ExportedKey
from ..parsing.keypath import KeyPath
from ..preconditions import Need, check, requires
from ..secure_channel import SecureChannelVersion, channel_version


def export_key(
    card: CardInterface,
    derivation_option: constants.DerivationOption,
    public_only: bool,
    keypath: Optional[Union[str, bytes, bytearray]] = None,
    make_current: bool = False,
    source: DerivationSource = DerivationSource.MASTER
) -> ExportedKey:
    """
    Export a key (public or private) from the card using an optional keypath.

    If derivation_option == CURRENT, keypath can be omitted or empty.

    Args:
        card: The card object
        derivation_option: e.g. DERIVE, CURRENT, DERIVE_AND_MAKE_CURRENT
        public_only: If True, export only public key
        keypath: BIP32-style string or packed bytes, or None if CURRENT.
            A string says where it starts: "m/0" at the master key, "../0"
            at the parent of the current key, "./0" or "0" at the current
            key
        make_current: Whether to update the card's current path
        source: Where a path in bytes starts: MASTER (0x00), PARENT (0x40),
            CURRENT (0x80)

    Returns:
        dict with optional 'public_key', 'private_key', 'chain_code'

    Raises:
        InvalidStateError: If the PIN is not verified, the card is not
            initialized, or a key is to be made current on a card that does
            not use Secure Channel V1.
        ValueError: If `source` names another start than the path string
            does, or the path does not start at the master key on applet
            4.0 and later, which exports from the master key only.
    """
    if (
        make_current
        or derivation_option == DerivationOption.DERIVE_AND_MAKE_CURRENT
    ):
        check(card.state, Need.SECURE_CHANNEL_V1, 'Making a key current')
    check(card.state, Need.PIN_VERIFIED)
    return _export(
        card,
        derivation_option,
        (
            KeyExportOption.PUBLIC_ONLY if public_only
            else KeyExportOption.PRIVATE_AND_PUBLIC
        ),
        keypath,
        make_current,
        source
    )


@requires(Need.PIN_VERIFIED)
def export_extended_public_key(
    card: CardInterface,
    keypath: Union[str, bytes, bytearray]
) -> ExportedKey:
    """
    Export the public key at a path with its chain code, from which the
    public keys of its non-hardened children derive without the card.

    Args:
        card: The card object
        keypath: BIP32-style string or packed bytes, of at least one
            component. A string says where it starts, as in `export_key`;
            bytes start at the master key.

    Returns:
        ExportedKey: The public key and the chain code.

    Raises:
        InvalidStateError: If the PIN is not verified or the card is not
            initialized.
        ValueError: If the path has no component: applet 4.0 and later
            refuse the master key, and earlier applets answer for it with
            a chain code that is not its own.
        APDUError: If the card refuses the path, as it does for five or
            more components under m/43'/60'/1581'.
    """
    return _export(
        card,
        DerivationOption.DERIVE,
        KeyExportOption.EXTENDED_PUBLIC,
        keypath,
        False,
        DerivationSource.MASTER
    )


def _export(
    card: CardInterface,
    derivation_option: constants.DerivationOption,
    export_option: KeyExportOption,
    keypath: Optional[Union[str, bytes, bytearray]],
    make_current: bool,
    source: DerivationSource
) -> ExportedKey:
    if keypath is None:
        if derivation_option != constants.DerivationOption.CURRENT:
            raise ValueError(
                "Keypath required unless using CURRENT derivation")
        data = b""
    elif isinstance(keypath, str):
        key_path = KeyPath(keypath)
        if source not in (DerivationSource.MASTER, key_path.source):
            raise ValueError(
                f"Path {keypath!r} starts at {key_path.source.name}, "
                f"not at {source.name}")
        data = key_path.data
        source = key_path.source
    elif isinstance(keypath, (bytes, bytearray)):
        if len(keypath) % 4 != 0:
            raise ValueError("Byte keypath must be a multiple of 4")
        data = bytes(keypath)
    else:
        raise TypeError("Keypath must be a string or bytes")

    if export_option == KeyExportOption.EXTENDED_PUBLIC and not data:
        raise ValueError(
            "An extended public key needs a path of at least one component")

    if (
        source != DerivationSource.MASTER
        and channel_version(card.state.version) == SecureChannelVersion.V2
    ):
        raise ValueError(
            "Applet 4.0 exports from the master key only; start at m")

    p1: int
    if make_current:
        p1 = DerivationOption.DERIVE_AND_MAKE_CURRENT
    else:
        p1 = derivation_option
    p1 |= source

    response = card.send_secure_apdu(
        ins=constants.INS_EXPORT_KEY,
        p1=p1,
        p2=export_option,
        data=data
    )

    outer = tlv.parse_tlv(response)
    tpl = outer.get(0xA1)
    if not tpl:
        raise ValueError("Missing keypair template (tag 0xA1)")

    inner = tlv.parse_tlv(tpl[0])

    return ExportedKey(
        public_key=inner.get(0x80, [None])[0],
        private_key=inner.get(0x81, [None])[0],
        chain_code=inner.get(0x82, [None])[0],
    )
