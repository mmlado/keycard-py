from dataclasses import dataclass
from typing import Optional

from cryptography.hazmat.primitives.asymmetric import ec

from ..exceptions import InvalidResponseError
from .capabilities import Capabilities
from .tlv import Template

STATUS_INITIALIZED = 0x10
STATUS_LEE_MODE = 0x20
STATUS_PIN_RETRIES_MASK = 0x0F


def _widen_short_template(data: bytes) -> bytes:
    # The applet tagged 4.0 declares the A4 template one byte short, which
    # cuts the Identity Certificate; restate the length to cover that byte.
    if len(data) < 3 or data[0] != 0xA4:
        return data
    if data[1] < 0x80:
        header = 2
    elif data[1] == 0x81:
        header = 3
    else:
        return data
    actual = len(data) - header
    if actual != data[header - 1] + 1 or actual > 0xFF:
        return data
    length = [actual] if actual < 0x80 else [0x81, actual]
    return bytes([0xA4, *length]) + bytes(data[header:])


def _checked_public_key(key: Optional[bytes]) -> Optional[bytes]:
    if key:
        try:
            ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256K1(), key)
        except ValueError as e:
            raise InvalidResponseError(
                'Secure Channel V1 public key is not a valid point') from e
    return key


@dataclass
class ApplicationInfo:
    """
    Represents parsed application information from a SELECT response.

    Fields a card version does not report are None.

    Attributes:
        capabilities (Optional[Capabilities]): The card's capabilities, if
            present.
        ecc_public_key (Optional[bytes]): Secure Channel V1 public key
            (3.x only).
        instance_uid (Optional[bytes]): Instance UID (3.x only).
        key_uid (Optional[bytes]): Unique identifier for the key, if present.
        version_major (int): Major version number of the application.
        version_minor (int): Minor version number of the application.
        free_pairing_slots (Optional[int]): Free pairing slots (3.x only).
        status (Optional[int]): Application status byte (4.x only).
        identity_certificate (Optional[bytes]): The card's Identity
            Certificate (4.x only).
    """
    capabilities: Optional[Capabilities]
    ecc_public_key: Optional[bytes]
    instance_uid: Optional[bytes]
    key_uid: Optional[bytes]
    version_major: int
    version_minor: int
    free_pairing_slots: Optional[int] = None
    status: Optional[int] = None
    identity_certificate: Optional[bytes] = None

    @property
    def is_initialized(self) -> bool:
        """
        Checks if the application is initialized: from the status byte on
        4.x, from the presence of the key UID before.

        Returns:
            bool: True if the application is initialized.
        """
        if self.status is not None:
            return bool(self.status & STATUS_INITIALIZED)
        return self.key_uid is not None

    @property
    def pin_retries(self) -> Optional[int]:
        """Remaining PIN attempts (4.x only)."""
        if self.status is None:
            return None
        return self.status & STATUS_PIN_RETRIES_MASK

    @property
    def is_lee_mode(self) -> bool:
        """Whether a LEE seed is loaded (4.x only)."""
        return self.status is not None and bool(self.status & STATUS_LEE_MODE)

    @staticmethod
    def parse(data: bytes) -> "ApplicationInfo":
        """
        Parses a SELECT response: the 0xA4 template or, when the reply
        starts with it, the bare 0x80 Secure Channel V1 public key of a 3.x
        card that is not initialized.

        Args:
            data (bytes): The response data.

        Returns:
            ApplicationInfo: The parsed application information.

        Raises:
            InvalidResponseError: If the response is not BER-TLV, neither
                starts with the public key nor holds the template, has no
                version in the template, or its Secure Channel V1 public key
                is not a valid point.
        """
        reply = Template(_widen_short_template(data))
        if data[:1] == b'\x80':
            public_key = reply.require(0x80)
            capabilities = Capabilities.CREDENTIALS_MANAGEMENT
            if public_key:
                capabilities |= Capabilities.SECURE_CHANNEL

            return ApplicationInfo(
                capabilities=capabilities,
                ecc_public_key=_checked_public_key(public_key),
                instance_uid=None,
                key_uid=None,
                version_major=0,
                version_minor=0,
            )

        inner = reply.template(0xA4)
        integers = inner.all(0x02)
        version = next((v for v in integers if len(v) == 2), None)
        if version is None:
            raise InvalidResponseError("Missing application version")
        free_slots = next((v[0] for v in integers if len(v) == 1), None)

        capability_bytes = inner.get(0x8D)
        status = inner.get(0x8C)

        return ApplicationInfo(
            capabilities=(
                Capabilities(capability_bytes[0])
                if capability_bytes else None
            ),
            ecc_public_key=_checked_public_key(inner.get(0x80)),
            instance_uid=inner.get(0x8F),
            key_uid=inner.get(0x8E),
            version_major=version[0],
            version_minor=version[1],
            free_pairing_slots=free_slots,
            status=status[0] if status else None,
            identity_certificate=inner.get(0x8A),
        )

    def __str__(self) -> str:
        def hexed(value: Optional[bytes]) -> Optional[str]:
            return value.hex() if value is not None else None

        return (
            f"ApplicationInfo(version="
            f"{self.version_major}.{self.version_minor}, "
            f"instance_uid={hexed(self.instance_uid)}, "
            f"key_uid={hexed(self.key_uid)}, "
            f"ecc_public_key={hexed(self.ecc_public_key)}, "
            f"capabilities={self.capabilities}, "
            f"free_pairing_slots={self.free_pairing_slots}, "
            f"status={self.status}, "
            f"identity_certificate={hexed(self.identity_certificate)})"
        )
