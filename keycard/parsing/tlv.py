from collections import defaultdict
from typing import Optional

from ber_tlv.tlv import BadLength, BadTag, Tlv, UnexpectedEnd

from keycard.exceptions import InvalidResponseError


def _parse_tlv(data: bytes) -> defaultdict[int, list[bytes]]:
    """
    Parses one level of BER-TLV encoded data.

    Constructed values are returned as raw bytes; parse them again to read
    their children.

    Args:
        data (bytes): The byte sequence to parse.

    Returns:
        defaultdict[int, list[bytes]]: The values of each tag, in the order
            they appear. Repeated tags keep every value.

    Raises:
        InvalidResponseError: If the data is not valid BER-TLV.
    """
    try:
        elements = Tlv.parse(bytes(data), recursive=False)
    except (BadTag, BadLength, UnexpectedEnd) as e:
        raise InvalidResponseError(f"Malformed TLV data: {e!r}") from e

    result: defaultdict[int, list[bytes]] = defaultdict(list)
    for tag, value in elements:
        result[tag].append(value)

    return result


class Template:
    """
    The tags of a reply, or of a template inside one.

    A missing template, a missing tag or a value of the wrong length raises
    InvalidResponseError naming the tag and where it was looked for.
    """

    def __init__(self, data: bytes, name: str = 'reply') -> None:
        """
        Raises:
            InvalidResponseError: If the data is not valid BER-TLV.
        """
        self._name = name
        self._values = _parse_tlv(data)

    def template(self, tag: int) -> 'Template':
        """The template under a tag."""
        values = self._values.get(tag)
        if not values:
            raise InvalidResponseError(
                f'No template 0x{tag:02X} in {self._name}')
        return Template(values[0], f'template 0x{tag:02X}')

    def get(self, tag: int, length: Optional[int] = None) -> Optional[bytes]:
        """The first value of a tag, or None without one."""
        values = self._values.get(tag)
        if not values:
            return None
        return self._checked(tag, values[0], length)

    def require(self, tag: int, length: Optional[int] = None) -> bytes:
        """The first value of a tag."""
        value = self.get(tag, length)
        if value is None:
            raise InvalidResponseError(f'No tag 0x{tag:02X} in {self._name}')
        return value

    def all(self, tag: int, length: Optional[int] = None) -> list[bytes]:
        """Every value of a tag, in order."""
        return [
            self._checked(tag, value, length)
            for value in self._values.get(tag, [])
        ]

    def _checked(
        self, tag: int, value: bytes, length: Optional[int]
    ) -> bytes:
        if length is not None and len(value) != length:
            raise InvalidResponseError(
                f'Tag 0x{tag:02X} in {self._name} is {len(value)} bytes, '
                f'not {length}')
        return value
