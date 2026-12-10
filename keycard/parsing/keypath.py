from ..constants import DerivationSource
from ..exceptions import InvalidResponseError

HARDENED = 0x80000000


class KeyPath:
    MAX_COMPONENTS = 10

    def __init__(
        self,
        path: str,
        *,
        from_master: bool = False,
        allow_empty: bool = False
    ):
        """
        Parse a BIP-32 path string.

        Args:
            path: "m/44'/60'" starts at the master key, "../0" at the
                parent of the current key, "./0" or "0" at the current key.
            from_master: Refuse a path that does not start at m.
            allow_empty: Read the empty string as the master key itself.

        Raises:
            TypeError: If the path is not a string.
            ValueError: If the path is empty unless allow_empty, a component
                is not a valid index, there are more than MAX_COMPONENTS
                components, or from_master and the path does not start at
                m.
        """
        if not isinstance(path, str):
            raise TypeError("Path must be a string")
        if path == '':
            if not allow_empty:
                raise ValueError("Empty path")
            self.source = DerivationSource.MASTER
            self.data = b''
            return
        self.source, components = self._parse_path_string(path)
        if len(components) > self.MAX_COMPONENTS:
            raise ValueError("Too many components in derivation path")
        if from_master and self.source != DerivationSource.MASTER:
            raise ValueError(f"Path {path!r} must start at m")
        self.data = self._encode_components(components)

    def _parse_path_string(
        self,
        path: str
    ) -> tuple[DerivationSource, list[int]]:
        tokens = path.split('/')
        first = tokens[0]
        if first == "m":
            source = DerivationSource.MASTER
            tokens = tokens[1:]
        elif first == "..":
            source = DerivationSource.PARENT
            tokens = tokens[1:]
        elif first == ".":
            source = DerivationSource.CURRENT
            tokens = tokens[1:]
        else:
            source = DerivationSource.CURRENT

        components = [self._parse_component(token) for token in tokens]
        return source, components

    def _parse_component(self, token: str) -> int:
        digits = token.removesuffix("'")
        if (
            not (digits.isascii() and digits.isdigit())
            or int(digits) >= HARDENED
        ):
            raise ValueError(f"Invalid component: {token}")

        value = int(digits)
        if digits != token:
            value |= HARDENED
        return value

    def _encode_components(self, components: list[int]) -> bytes:
        return b''.join(comp.to_bytes(4, 'big') for comp in components)

    def to_string(self) -> str:
        prefix = {
            DerivationSource.MASTER: 'm',
            DerivationSource.PARENT: '..',
            DerivationSource.CURRENT: '.'
        }.get(self.source, '.')
        return _written(prefix, self.data)


def parse(data: bytes) -> str:
    '''
    Returns the key path, from m, of a reply that gives it as 4-byte
    big-endian components, such as GET STATUS for the current key.

    Raises:
        InvalidResponseError: If the reply is not a whole number of
            components.
    '''
    if len(data) % 4:
        raise InvalidResponseError(
            f'Key path of {len(data)} bytes is not a whole number of '
            '4-byte components')
    return _written('m', data)


def _written(prefix: str, data: bytes) -> str:
    components = []
    for i in range(0, len(data), 4):
        val = int.from_bytes(data[i:i+4], 'big')
        if val & HARDENED:
            components.append(f"{val & 0x7FFFFFFF}'")
        else:
            components.append(str(val))

    return '/'.join([prefix] + components)
