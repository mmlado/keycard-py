import socket
import struct

from keycard import constants
from keycard.apdu import APDUResponse
from keycard.ident_applet import IdentApplet, create_identity

from tests.identity_helpers import TEST_CA_PRIVATE_KEY


class SimulatorTransport:
    """Reaches the card that tools/KeycardSimulator.java serves over TCP."""

    def __init__(self, address: str) -> None:
        host, port = address.rsplit(':', 1)
        self.socket = socket.create_connection((host, int(port)))
        self.answers = self.socket.makefile('rb')

    def connect(self) -> None:
        pass

    def send_apdu(self, apdu: bytes) -> APDUResponse:
        self.socket.sendall(struct.pack('>I', len(apdu)) + apdu)
        length, = struct.unpack('>I', self.answers.read(4))
        answer = self.answers.read(length + 2)
        return APDUResponse(answer[:-2], int.from_bytes(answer[-2:], 'big'))

    def new_card(self) -> None:
        """Swaps in a card that nothing was done to."""
        assert self.send_apdu(b'').status_word == constants.SW_SUCCESS

    def disconnect(self) -> None:
        self.answers.close()
        self.socket.close()


def store_identity(transport: SimulatorTransport) -> None:
    """Gives a card without an Identity Certificate one from the Test CA."""
    applet = IdentApplet(transport)
    if applet.select() is None:
        applet.store(*create_identity(TEST_CA_PRIVATE_KEY.to_bytes(32, 'big')))


def connect(address: str) -> SimulatorTransport:
    transport = SimulatorTransport(address)
    store_identity(transport)
    return transport
