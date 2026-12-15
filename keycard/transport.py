from types import TracebackType
from typing import Protocol

from smartcard.Exceptions import CardConnectionException
from smartcard.System import readers
from smartcard.pcsc.PCSCReader import PCSCReader
from smartcard.scard import (
    SCARD_E_SHARING_VIOLATION,
    SCARD_SHARE_EXCLUSIVE,
    SCARD_SHARE_SHARED,
    SCARD_UNPOWER_CARD,
)

from .apdu import APDUResponse
from .exceptions import CardInUseError, TransportError


class CardTransport(Protocol):
    '''
    The link that carries APDUs between the client and one card, such as a
    PC/SC reader or a card simulator. When send_apdu raises, the card may or
    may not have run the command.
    '''

    def connect(self) -> None:
        '''Opens the link to the card.'''
        ...

    def disconnect(self) -> None:
        '''Closes the link to the card.'''
        ...

    def send_apdu(self, apdu: bytes) -> APDUResponse:
        '''Sends one command APDU and returns the card's response.'''
        ...


def reader_names() -> list[str]:
    '''Returns the names of the PC/SC readers, in PC/SC order.'''
    return [reader.name for reader in readers()]


def _find_reader(wanted: int | str) -> PCSCReader:
    found = readers()
    if not found:
        raise TransportError('No smart card readers found')
    if isinstance(wanted, int):
        return found[wanted]

    matches = (
        [reader for reader in found if reader.name == wanted]
        or [reader for reader in found if reader.name.startswith(wanted)])
    if len(matches) != 1:
        count = 'More than one' if matches else 'No'
        names = ', '.join(repr(reader.name) for reader in found)
        raise TransportError(
            f'{count} smart card reader matches {wanted!r}. Found: {names}')
    return matches[0]


class Transport:
    def __init__(
        self,
        exclusive: bool = False,
        reader: int | str = 0
    ) -> None:
        '''
        Args:
            exclusive: Connect in exclusive mode, in which no other program
                can connect to the reader while this connection is open,
                and which fails while another has the card open. The
                default is shared mode, in which other programs can send
                APDUs to the card too.
            reader: The PC/SC reader that connect() uses when it is given
                none: an index or a name, as connect() takes.
        '''
        self.connection: PCSCReader = None
        self.exclusive = exclusive
        self.reader = reader

    def __enter__(self) -> 'Transport':
        self.connect()
        return self

    def __exit__(
        self,
        type_: type[BaseException] | None,
        value: BaseException | None,
        traceback: TracebackType | None
    ) -> None:
        self.disconnect()

    def connect(self, reader: int | str | None = None) -> None:
        '''
        Connects to the card in a reader. Disconnecting powers the card
        down, which ends its secure channel and PIN verification.

        Args:
            reader: The index of the PC/SC reader, or its name: the whole
                name, or a start of it that no other reader's name has.
                The default is the reader given to Transport. It counts
                for this connection only.

        Raises:
            TransportError: If there is no reader, or not exactly one
                matches the name.
            IndexError: If no reader has the index.
            CardInUseError: If another program holds the card: in
                exclusive mode, or in any mode for an exclusive connect.
        '''
        connection = _find_reader(
            self.reader if reader is None else reader).createConnection()
        try:
            connection.connect(
                mode=(
                    SCARD_SHARE_EXCLUSIVE if self.exclusive
                    else SCARD_SHARE_SHARED
                ),
                # A card left powered keeps its PIN verified for others.
                disposition=SCARD_UNPOWER_CARD
            )
        except CardConnectionException as error:
            if error.hresult == SCARD_E_SHARING_VIOLATION:
                raise CardInUseError(
                    'Another program holds the card') from error
            raise
        self.connection = connection

    def disconnect(self) -> None:
        if self.connection:
            self.connection.disconnect()
            self.connection = None

    def send_apdu(self, apdu: bytes) -> APDUResponse:
        if not self.connection:
            self.connect()

        apdu_list = list(apdu)

        response, sw1, sw2 = self.connection.transmit(apdu_list)

        sw = (sw1 << 8) | sw2
        return APDUResponse(bytes(response), sw)
