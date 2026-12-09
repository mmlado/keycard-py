from typing import Optional

from ..constants import StorageSlot
from ..exceptions import InvalidResponseError

MAX_DATA_SIZE = 127
NDEF_MAX_SIZE = 512
# Largest multiple of 4 that fits the 223-byte Secure Channel V1 payload.
NDEF_CHUNK_SIZE = 220
CHUNKED_NDEF_VERSION = (3, 2)
SEGMENTED_NDEF_VERSION = (4, 0)


def store_requests(
    data: bytes,
    slot: StorageSlot,
    version: tuple[int, int]
) -> list[tuple[int, bytes]]:
    """
    Plan the STORE DATA commands that store data in a slot.

    Args:
        data: The data to store.
        slot: Where to store it.
        version: The applet's major and minor version.

    Returns:
        list[tuple[int, bytes]]: P2 and the data of each command. NDEF data
        from applet 3.2 is split into chunks, with P2 the offset in 4-byte
        units; anything else is one command with P2 0.

    Raises:
        ValueError: If the data is longer than 127 bytes, or than 512 bytes
            for NDEF from applet 3.2.
    """
    if slot == StorageSlot.NDEF and version >= CHUNKED_NDEF_VERSION:
        if len(data) > NDEF_MAX_SIZE:
            raise ValueError(
                f"NDEF data too long. Maximum allowed is {NDEF_MAX_SIZE} "
                "bytes.")
        return [
            (offset // 4, data[offset:offset + NDEF_CHUNK_SIZE])
            for offset in range(0, max(len(data), 1), NDEF_CHUNK_SIZE)
        ]

    if len(data) > MAX_DATA_SIZE:
        raise ValueError(
            f"Data too long. Maximum allowed is {MAX_DATA_SIZE} bytes.")
    return [(0, data)]


def ndef_next(data: bytes) -> Optional[int]:
    """
    Decide how to go on reading an NDEF file in segments.

    Args:
        data: The part of the file read so far, from its start.

    Returns:
        Optional[int]: The P2 of the next GET DATA, the offset in 4-byte
        units, or None when the file is complete.

    Raises:
        InvalidResponseError: If the 2-byte length header is missing, or
            an incomplete file is not aligned to 4 bytes.
    """
    if len(data) < 2:
        raise InvalidResponseError("NDEF data is missing its length header")
    if len(data) >= _ndef_size(data):
        return None
    if len(data) % 4:
        raise InvalidResponseError("NDEF segment not aligned to 4 bytes")
    return len(data) // 4


def _ndef_size(data: bytes) -> int:
    return int.from_bytes(data[:2], 'big') + 2


def ndef_file(data: bytes) -> bytes:
    """
    Trim a complete NDEF read to the file its length header gives.

    Args:
        data: The NDEF data read, from its start.

    Returns:
        bytes: The NDEF file, starting with its 2-byte length.
    """
    return data[:_ndef_size(data)]
