from dataclasses import dataclass, field

from ..exceptions import InvalidResponseError

VERSION = 1
# The length field allows 31, but other clients write and show 20.
MAX_NAME_LENGTH = 20
MAX_WALLET = 0xFFFFFFFF
# A range of a few bytes can state 2^32 wallets.
MAX_WALLETS = 100_000


@dataclass
class Metadata:
    """
    The card's name and wallets, as clients keep them in the PUBLIC data
    slot.

    ``Metadata.parse(card.get_data())`` reads them, and
    ``card.store_data(metadata.to_bytes())`` writes them.

    Attributes:
        name (str): The card's name.
        wallets (set[int]): The numbers of the wallets in use.
    """
    name: str = ''
    wallets: set[int] = field(default_factory=set)

    @classmethod
    def parse(cls, data: bytes) -> 'Metadata':
        """
        Reads the data of the PUBLIC slot.

        Args:
            data (bytes): The data, which is empty on a card that has no
                metadata.

        Raises:
            InvalidResponseError: If the data is empty or cut short, has
                another version than 1, a name that is not UTF-8, a number
                of more than 4 bytes or a wallet over 2^32 - 1, or its
                ranges hold more than 100,000 wallets.
        """
        if not data:
            raise InvalidResponseError('No metadata')
        version = data[0] >> 5
        if version != VERSION:
            raise InvalidResponseError(
                f'Metadata has version {version}, not {VERSION}')

        offset = 1 + (data[0] & 0x1F)
        if offset > len(data):
            raise InvalidResponseError('Metadata name is cut short')
        try:
            name = data[1:offset].decode('utf-8')
        except UnicodeDecodeError as e:
            raise InvalidResponseError('Metadata name is not UTF-8') from e

        wallets: set[int] = set()
        total = 0
        while offset < len(data):
            first, offset = _read_number(data, offset)
            following, offset = _read_number(data, offset)
            last = first + following
            if last > MAX_WALLET:
                raise InvalidResponseError(
                    f'Metadata wallet {last} is over {MAX_WALLET}')
            total += following + 1
            if total > MAX_WALLETS:
                raise InvalidResponseError(
                    f'Metadata has more than {MAX_WALLETS} wallets')
            wallets.update(range(first, last + 1))
        return cls(name, wallets)

    def to_bytes(self) -> bytes:
        """
        Returns the data for the PUBLIC slot, which takes up to 127 bytes.

        Raises:
            ValueError: If the name is longer than 20 bytes in UTF-8, a
                wallet is not between 0 and 2^32 - 1, or there are more than
                100,000 wallets.
        """
        name = self.name.encode('utf-8')
        if len(name) > MAX_NAME_LENGTH:
            raise ValueError(
                f'Card name must be at most {MAX_NAME_LENGTH} bytes')
        if len(self.wallets) > MAX_WALLETS:
            raise ValueError(f'More than {MAX_WALLETS} wallets')

        ranges: list[tuple[int, int]] = []
        for wallet in sorted(self.wallets):
            if not 0 <= wallet <= MAX_WALLET:
                raise ValueError(
                    f'Wallet {wallet} is not between 0 and {MAX_WALLET}')
            if ranges and wallet == sum(ranges[-1]) + 1:
                first, following = ranges[-1]
                ranges[-1] = (first, following + 1)
            else:
                ranges.append((wallet, 0))

        return bytes([VERSION << 5 | len(name)]) + name + b''.join(
            _number(first) + _number(following)
            for first, following in ranges)


def _read_number(data: bytes, offset: int) -> tuple[int, int]:
    """The number at an offset, and the offset after it."""
    start = offset + 1
    if start > len(data):
        raise InvalidResponseError('Metadata number is cut short')
    head = data[offset]
    if head < 0x80:
        return head, start

    length = head & 0x7F
    if not 1 <= length <= 4:
        raise InvalidResponseError(
            f'Metadata number is {length} bytes, not 1 to 4')
    end = start + length
    if end > len(data):
        raise InvalidResponseError('Metadata number is cut short')
    return int.from_bytes(data[start:end], 'big'), end


def _number(value: int) -> bytes:
    if value < 0x80:
        return bytes([value])
    length = (value.bit_length() + 7) // 8
    return bytes([0x80 | length]) + value.to_bytes(length, 'big')
