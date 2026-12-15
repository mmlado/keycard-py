import pytest
from unittest.mock import MagicMock, create_autospec, patch
from smartcard.CardConnectionDecorator import CardConnectionDecorator
from smartcard.Exceptions import CardConnectionException, NoCardException
from smartcard.scard import (
    SCARD_E_NO_SMARTCARD,
    SCARD_E_SHARING_VIOLATION,
    SCARD_SHARE_EXCLUSIVE,
    SCARD_SHARE_SHARED,
    SCARD_UNPOWER_CARD,
    SCARD_W_UNRESPONSIVE_CARD,
)
from keycard.keycard import KeyCard
from keycard.transport import Transport, reader_names
from keycard.apdu import APDUResponse
from keycard.exceptions import CardInUseError, TransportError


@patch("keycard.transport.readers")
def test_transport_connect_success(mock_readers):
    mock_connection = MagicMock()
    mock_reader = MagicMock()
    mock_reader.createConnection.return_value = mock_connection
    mock_readers.return_value = [mock_reader]

    transport = Transport()
    transport.connect()

    mock_readers.assert_called_once()
    mock_connection.connect.assert_called_once()
    assert transport.connection == mock_connection


@patch("keycard.transport.readers", return_value=[])
def test_transport_connect_no_reader(mock_readers):
    transport = Transport()
    with pytest.raises(TransportError, match="No smart card readers found"):
        transport.connect()


@patch("keycard.transport.readers")
def test_send_apdu_success(mock_readers):
    mock_connection = MagicMock()
    mock_connection.transmit.return_value = ([1, 2, 3], 0x90, 0x00)

    mock_reader = MagicMock()
    mock_reader.createConnection.return_value = mock_connection
    mock_readers.return_value = [mock_reader]

    transport = Transport()
    transport.connection = mock_connection

    apdu = b"\x00\xA4\x04\x00"
    response = transport.send_apdu(apdu)

    mock_connection.transmit.assert_called_once_with(list(apdu))
    assert isinstance(response, APDUResponse)
    assert response.data == b'\x01\x02\x03'
    assert isinstance(response.data, bytes)
    assert response.status_word == 0x9000


@patch("keycard.transport.readers")
def test_send_apdu_auto_connect(mock_readers):
    mock_connection = MagicMock()
    mock_connection.transmit.return_value = ([0x90], 0x90, 0x00)

    mock_reader = MagicMock()
    mock_reader.createConnection.return_value = mock_connection
    mock_readers.return_value = [mock_reader]

    transport = Transport()
    response = transport.send_apdu(b"\x00")

    assert isinstance(response, APDUResponse)
    assert response.status_word == 0x9000
    assert mock_connection.connect.called


@patch("keycard.transport.readers")
def test_transport_context_manager(mock_readers):
    mock_connection = MagicMock()
    mock_reader = MagicMock()
    mock_reader.createConnection.return_value = mock_connection
    mock_readers.return_value = [mock_reader]

    with Transport() as transport:
        assert transport.connection == mock_connection

    mock_connection.disconnect.assert_called_once()
    assert transport.connection is None


def test_exit_without_connection():
    transport = Transport()
    transport.connection = None

    transport.__exit__(None, None, None)
    assert transport.connection is None


@pytest.fixture
def connection():
    connection = create_autospec(CardConnectionDecorator, instance=True)
    connection.transmit.return_value = ([], 0x90, 0x00)
    reader = MagicMock()
    reader.createConnection.return_value = connection
    with patch('keycard.transport.readers', return_value=[reader]):
        yield connection


@pytest.mark.parametrize('arguments,mode', [
    ({}, SCARD_SHARE_SHARED),
    ({'exclusive': False}, SCARD_SHARE_SHARED),
    ({'exclusive': True}, SCARD_SHARE_EXCLUSIVE),
], ids=['default', 'shared', 'exclusive'])
def test_connect_mode_and_disposition(connection, arguments, mode):
    Transport(**arguments).connect()

    connection.connect.assert_called_once_with(
        mode=mode, disposition=SCARD_UNPOWER_CARD)


def test_send_apdu_connects_in_the_chosen_mode(connection):
    Transport(exclusive=True).send_apdu(b'\x00')

    connection.connect.assert_called_once_with(
        mode=SCARD_SHARE_EXCLUSIVE, disposition=SCARD_UNPOWER_CARD)


def test_keycard_context_connects_in_the_chosen_mode(connection):
    with KeyCard(Transport(exclusive=True)):
        connection.connect.assert_called_once_with(
            mode=SCARD_SHARE_EXCLUSIVE, disposition=SCARD_UNPOWER_CARD)

    connection.disconnect.assert_called_once_with()


@pytest.mark.parametrize('exclusive', [True, False])
def test_card_held_by_another_program(connection, exclusive):
    connection.connect.side_effect = CardConnectionException(
        'Unable to connect', hresult=SCARD_E_SHARING_VIOLATION)
    transport = Transport(exclusive=exclusive)

    with pytest.raises(CardInUseError) as error:
        transport.connect()

    assert isinstance(error.value, TransportError)
    assert transport.connection is None


@pytest.mark.parametrize('error', [
    CardConnectionException(
        'Unable to connect', hresult=SCARD_W_UNRESPONSIVE_CARD),
    CardConnectionException('Unable to connect'),
    NoCardException('Unable to connect', hresult=SCARD_E_NO_SMARTCARD),
], ids=['unresponsive', 'no-hresult', 'no-card'])
def test_other_connect_errors_stay_as_they_are(connection, error):
    connection.connect.side_effect = error
    transport = Transport(exclusive=True)

    with pytest.raises(type(error)) as raised:
        transport.connect()

    assert raised.value is error
    assert transport.connection is None


ACS = 'ACS ACR122U PICC Interface 00 00'
ACS_SAM = 'ACS ACR122U PICC Interface 00 00 SAM'
GEMALTO = 'Gemalto PC Twin Reader 01 00'
NAMES = [GEMALTO, ACS_SAM, ACS]


def named_reader(name):
    reader = MagicMock()
    reader.name = name
    reader.createConnection.return_value = create_autospec(
        CardConnectionDecorator, instance=True)
    reader.createConnection.return_value.transmit.return_value = (
        [], 0x90, 0x00)
    return reader


@pytest.fixture
def connected():
    """Lists the names of the readers connected to, in order."""
    found = [named_reader(name) for name in NAMES]
    names = []
    for reader in found:
        connection = reader.createConnection.return_value
        connection.connect.side_effect = (
            lambda name=reader.name, **_: names.append(name))
    with patch('keycard.transport.readers', return_value=found):
        yield names


def test_reader_names(connected):
    assert reader_names() == NAMES


@patch('keycard.transport.readers', return_value=[])
def test_reader_names_without_a_reader(mock_readers):
    assert reader_names() == []


READERS = pytest.mark.parametrize('reader,name', [
    (0, GEMALTO),
    (2, ACS),
    (GEMALTO, GEMALTO),
    ('Gemalto', GEMALTO),
    (ACS, ACS),
    (ACS_SAM, ACS_SAM),
], ids=['first', 'index', 'name', 'start', 'name that starts another', 'long'])


@READERS
def test_connect_takes_an_index_or_a_name(connected, reader, name):
    Transport().connect(reader)

    assert connected == [name]


@READERS
def test_connect_uses_the_reader_of_the_transport(connected, reader, name):
    Transport(reader=reader).connect()

    assert connected == [name]


def test_default_is_the_first_reader(connected):
    Transport().connect()
    with KeyCard():
        pass

    assert connected == [GEMALTO, GEMALTO]


@pytest.mark.parametrize('reader', [0, 'Gemalto'])
def test_reader_given_to_connect_goes_first(connected, reader):
    transport = Transport(reader=ACS)

    transport.connect(reader)
    transport.disconnect()
    transport.connect()

    assert connected == [GEMALTO, ACS]


def test_send_apdu_connects_to_the_reader_of_the_transport(connected):
    Transport(reader=ACS).send_apdu(b'\x00')

    assert connected == [ACS]


def test_keycard_context_connects_to_the_reader_of_the_transport(connected):
    with KeyCard(Transport(reader=ACS)):
        assert connected == [ACS]


@pytest.mark.parametrize('reader,count', [
    ('ACS', 'More than one'),
    ('', 'More than one'),
    ('gemalto', 'No'),
    ('Twin', 'No'),
    (GEMALTO + ' 00', 'No'),
])
def test_name_that_not_one_reader_matches(connected, reader, count):
    transport = Transport(reader=reader)

    with pytest.raises(TransportError) as error:
        transport.connect()

    assert str(error.value) == (
        f"{count} smart card reader matches '{reader}'. "
        f"Found: '{GEMALTO}', '{ACS_SAM}', '{ACS}'")
    assert connected == []
    assert transport.connection is None


@patch('keycard.transport.readers', return_value=[])
def test_connect_by_name_without_a_reader(mock_readers):
    with pytest.raises(TransportError, match='No smart card readers found'):
        Transport(reader='ACS').connect()


def test_connect_refuses_an_index_without_a_reader(connected):
    with pytest.raises(IndexError):
        Transport().connect(len(NAMES))
