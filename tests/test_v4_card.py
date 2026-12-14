import pytest

from keycard import constants
from keycard.apdu import APDUResponse, command
from keycard.exceptions import APDUError
from keycard.parsing.application_info import ApplicationInfo
from keycard.parsing.application_status import ApplicationStatus
from keycard.secure_channel import SecureChannelV2

from tests.v4_card import V4Card

PIN = '123456'
PUK = '123456789012'
SELECT = bytes([0x00, 0xA4, 0x04, 0x00, 0x08]) + constants.KEYCARD_AID
GET_STATUS = constants.INS_GET_STATUS
VERIFY_PIN = constants.INS_VERIFY_PIN
UNBLOCK_PIN = constants.INS_UNBLOCK_PIN


def selected():
    card = V4Card()
    assert card.send_apdu(SELECT).status_word == 0x9000
    return card


def open_channel(card):
    return SecureChannelV2.open(
        card, card.identity.certificate, [constants.TEST_CA_PUBLIC_KEY], [])


def secured(card, session, ins, data=b''):
    return session.unwrap(card.send_apdu(session.wrap(ins, 0, 0, data)))


def initialized():
    card = selected()
    session = open_channel(card)
    secured(card, session, constants.INS_INIT, (PIN + PUK).encode())
    return card, session


def test_select_before_init_reports_applet_4_0_not_initialized():
    response = V4Card().send_apdu(SELECT)

    assert response.status_word == 0x9000
    info = ApplicationInfo.parse(response.data)
    assert (info.version_major, info.version_minor) == (4, 0)
    assert not info.is_initialized
    assert info.identity_certificate is not None


def test_open_is_signed_by_the_identity_key_and_starts_the_counter():
    card = selected()

    session = open_channel(card)

    assert session.is_open
    assert card.channel is not None
    assert card.counter == 0


def test_a_secured_command_runs_under_the_channel():
    card, session = initialized()

    reply = secured(card, session, GET_STATUS)

    assert reply[0] == 0xA3
    assert card.inner_apdus[-1] == bytes([0x80, GET_STATUS, 0, 0, 0])
    assert card.counter == 2


def test_a_secured_command_without_a_channel_answers_6985():
    card = selected()

    response = card.send_apdu(command(0x80, 0x18, 0, 0, bytes(16)))

    assert response == APDUResponse(b'', 0x6985)
    assert card.inner_apdus == []


def test_a_bad_tag_drops_the_channel_with_6982():
    card, session = initialized()
    apdu = session.wrap(GET_STATUS, 0, 0, b'')

    response = card.send_apdu(apdu[:-1] + bytes([apdu[-1] ^ 1]))

    assert response == APDUResponse(b'', 0x6982)
    assert card.channel is None
    assert len(card.inner_apdus) == 1


def test_data_too_short_for_a_command_drops_the_channel_with_6982():
    card, _ = initialized()
    h2c, _ = card.channel
    nonce = card.counter.to_bytes(13, 'big')
    data = h2c.encrypt(nonce, bytes([0x80, GET_STATUS, 0, 0]), None)

    response = card.send_apdu(command(0x80, 0x18, 0, 0, data))

    assert response == APDUResponse(b'', 0x6982)
    assert card.channel is None


def test_after_a_bad_tag_commands_need_a_new_channel():
    card, session = initialized()
    apdu = session.wrap(GET_STATUS, 0, 0, b'')
    card.send_apdu(apdu[:-1] + bytes([apdu[-1] ^ 1]))

    assert card.send_apdu(apdu) == APDUResponse(b'', 0x6985)

    session = open_channel(card)
    assert secured(card, session, GET_STATUS)[0] == 0xA3
    with pytest.raises(APDUError) as error:
        secured(card, session, 0x99)
    assert error.value.sw == 0x6D00
    assert card.channel is not None


@pytest.mark.parametrize('delta', [1, -1], ids=['longer', 'shorter'])
def test_an_inner_lc_not_matching_the_data_drops_the_channel_with_6982(
    delta
):
    card, session = initialized()
    h2c, _ = card.channel
    nonce = card.counter.to_bytes(13, 'big')
    pin = PIN.encode()
    inner = bytes([0x80, VERIFY_PIN, 0, 0, len(pin) + delta]) + pin
    data = h2c.encrypt(nonce, inner, None)
    before = list(card.inner_apdus)

    response = card.send_apdu(command(0x80, 0x18, 0, 0, data))

    assert response == APDUResponse(b'', 0x6982)
    assert card.channel is None
    assert card.inner_apdus == before
    apdu = session.wrap(GET_STATUS, 0, 0, b'')
    assert card.send_apdu(apdu) == APDUResponse(b'', 0x6985)
    session = open_channel(card)
    assert pin_tries(card, session) == 3
    assert card.channel is not None


def refused(card, session, ins, data):
    with pytest.raises(APDUError) as error:
        secured(card, session, ins, data)
    return error.value.sw


def pin_tries(card, session):
    reply = secured(card, session, GET_STATUS)
    return ApplicationStatus.parse(reply).pin_retry_count


def blocked():
    card, session = initialized()
    for _ in range(3):
        refused(card, session, VERIFY_PIN, b'000000')
    return card, session


def test_wrong_pins_count_the_tries_down_to_a_block():
    card, session = initialized()
    assert pin_tries(card, session) == 3

    sws = [refused(card, session, VERIFY_PIN, b'000000') for _ in range(3)]

    assert sws == [0x63C2, 0x63C1, 0x63C0]
    assert refused(card, session, VERIFY_PIN, PIN.encode()) == 0x63C0
    assert refused(card, session, VERIFY_PIN, b'000000') == 0x63C0
    assert pin_tries(card, session) == 0


def test_the_right_pin_restores_the_tries():
    card, session = initialized()
    refused(card, session, VERIFY_PIN, b'000000')
    refused(card, session, VERIFY_PIN, b'000000')

    assert secured(card, session, VERIFY_PIN, PIN.encode()) == b''

    assert pin_tries(card, session) == 3
    assert refused(card, session, VERIFY_PIN, b'000000') == 0x63C2


MALFORMED_PINS = [b'12345', b'1234567', b'12345a']
MALFORMED_IDS = ['5 digits', '7 digits', 'letter']


@pytest.mark.parametrize('pin', MALFORMED_PINS, ids=MALFORMED_IDS)
def test_a_malformed_pin_is_refused_with_6a80_without_a_try(pin):
    card, session = initialized()

    assert refused(card, session, VERIFY_PIN, pin) == 0x6A80

    assert pin_tries(card, session) == 3
    info = ApplicationInfo.parse(card.send_apdu(SELECT).data)
    assert info.pin_retries == 3
    session = open_channel(card)
    assert secured(card, session, VERIFY_PIN, PIN.encode()) == b''


@pytest.mark.parametrize('pin', MALFORMED_PINS, ids=MALFORMED_IDS)
def test_a_malformed_pin_is_refused_with_6a80_while_blocked(pin):
    card, session = blocked()

    assert refused(card, session, VERIFY_PIN, pin) == 0x6A80

    assert pin_tries(card, session) == 0
    assert refused(card, session, VERIFY_PIN, PIN.encode()) == 0x63C0


@pytest.mark.parametrize('tries', [3, 2, 0])
def test_select_reports_the_tries_left(tries):
    card, session = initialized()
    for _ in range(3 - tries):
        refused(card, session, VERIFY_PIN, b'000000')

    info = ApplicationInfo.parse(card.send_apdu(SELECT).data)

    assert info.is_initialized
    assert info.pin_retries == tries


def test_unblock_pin_with_the_right_puk_restores_the_tries():
    card, session = blocked()
    new_pin = b'654321'

    assert secured(card, session, UNBLOCK_PIN, PUK.encode() + new_pin) == b''

    assert pin_tries(card, session) == 3
    assert secured(card, session, VERIFY_PIN, new_pin) == b''
    assert refused(card, session, VERIFY_PIN, PIN.encode()) == 0x63C2


def test_unblock_pin_with_a_wrong_puk_keeps_the_block():
    card, session = blocked()

    sw = refused(card, session, UNBLOCK_PIN, b'000000000000654321')

    assert sw == 0x63C4
    assert pin_tries(card, session) == 0
    assert refused(card, session, VERIFY_PIN, PIN.encode()) == 0x63C0


def test_unblock_pin_is_refused_while_tries_are_left():
    card, session = initialized()
    refused(card, session, VERIFY_PIN, b'000000')

    sw = refused(card, session, UNBLOCK_PIN, PUK.encode() + b'654321')

    assert sw == 0x6985
    assert pin_tries(card, session) == 2
    assert secured(card, session, VERIFY_PIN, PIN.encode()) == b''
