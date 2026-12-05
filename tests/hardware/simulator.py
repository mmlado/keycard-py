import socket
import struct

from keycard import constants
from keycard.apdu import APDUResponse

from tests.identity_helpers import make_card_identity

IDENT_AID = bytes.fromhex('A00000080400010401')


class SimulatorTransport:
    """Reaches the card that tools/KeycardSimulator.java serves over TCP."""

    def __init__(self, address: str) -> None:
        host, port = address.rsplit(':', 1)
        self.socket = socket.create_connection((host, int(port)))
        self.answers = self.socket.makefile('rb')

    def send_apdu(self, apdu: bytes) -> APDUResponse:
        self.socket.sendall(struct.pack('>I', len(apdu)) + apdu)
        length, = struct.unpack('>I', self.answers.read(4))
        answer = self.answers.read(length + 2)
        return APDUResponse(answer[:-2], int.from_bytes(answer[-2:], 'big'))

    def disconnect(self) -> None:
        self.answers.close()
        self.socket.close()


def store_identity(transport: SimulatorTransport) -> None:
    """Gives a card without an Identity Certificate one from the Test CA."""
    select = bytes([
        constants.CLAISO7816, constants.INS_SELECT, 0x04, 0x00,
        len(IDENT_AID)]) + IDENT_AID
    if transport.send_apdu(select).data:
        return

    identity = make_card_identity()
    private_key = identity.private_key.private_numbers().private_value
    data = identity.certificate + private_key.to_bytes(32, 'big')
    stored = transport.send_apdu(bytes([
        constants.CLA_PROPRIETARY, constants.INS_STORE_DATA, 0x00, 0x00,
        len(data)]) + data)
    assert stored.status_word == constants.SW_SUCCESS


def connect(address: str) -> SimulatorTransport:
    transport = SimulatorTransport(address)
    store_identity(transport)
    return transport
