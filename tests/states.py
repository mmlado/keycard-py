from typing import Any, Optional

from keycard.card_state import CardState
from keycard.pairing import Pairing
from keycard.parsing.application_info import ApplicationInfo
from keycard.secure_channel import SecureChannelV1

CARD_PUBLIC_KEY = b'\x04' + b'\x01' * 64


def application_info(
    version: tuple[int, int] = (3, 2),
    initialized: bool = True,
    **fields: Any
) -> ApplicationInfo:
    """The SELECT answer of a card of this version."""
    major, minor = version
    if version >= (4, 0):
        info = ApplicationInfo(
            capabilities=None,
            ecc_public_key=None,
            instance_uid=None,
            key_uid=None,
            version_major=major,
            version_minor=minor,
            status=0x13 if initialized else 0x00,
        )
    else:
        info = ApplicationInfo(
            capabilities=None,
            ecc_public_key=CARD_PUBLIC_KEY,
            instance_uid=bytes(16),
            key_uid=bytes(32) if initialized else None,
            version_major=major,
            version_minor=minor,
        )
    for name, value in fields.items():
        setattr(info, name, value)
    return info


def open_session() -> SecureChannelV1:
    return SecureChannelV1(
        enc_key=bytes(32), mac_key=bytes(32), iv=bytes(16),
        authenticated=True)


def card_state(
    version: tuple[int, int] = (3, 2),
    initialized: bool = True,
    channel: bool = True,
    pin: bool = True,
    pairing: Optional[Pairing] = None,
    **fields: Any
) -> CardState:
    """A selected card's state, reached through the events."""
    state = CardState()
    state.selected(application_info(version, initialized, **fields))
    if pairing is not None:
        state.paired(pairing)
    if channel:
        state.channel_opened(open_session())
    if pin:
        state.pin_verified()
    return state
