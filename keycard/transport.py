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


class Transport:
    def __init__(self, exclusive: bool = False) -> None:
        '''
        Args:
            exclusive: Connect in exclusive mode, in which no other program
                can connect to the reader while this connection is open,
                and which fails while another has the card open. The
                default is shared mode, in which other programs can send
                APDUs to the card too.
        '''
        self.connection: PCSCReader = None
        self.exclusive = exclusive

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

    def connect(self, index: int = 0) -> None:
        '''
        Connects to the card in a reader. Disconnecting powers the card
        down, which ends its secure channel and PIN verification.

        Args:
            index: The index of the PC/SC reader.

        Raises:
            TransportError: If there is no reader.
            CardInUseError: If another program holds the card: in
                exclusive mode, or in any mode for an exclusive connect.
        '''
        r = readers()
        if not r:
            raise TransportError('No smart card readers found')
        connection = r[index].createConnection()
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
