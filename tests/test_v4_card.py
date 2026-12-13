import pytest

from keycard import constants
from keycard.apdu import APDUResponse, command
from keycard.exceptions import APDUError
from keycard.parsing.application_info import ApplicationInfo
from keycard.secure_channel import SecureChannelV2

from tests.v4_card import V4Card

PIN = '123456'
PUK = '123456789012'
SELECT = bytes([0x00, 0xA4, 0x04, 0x00, 0x08]) + constants.KEYCARD_AID
GET_STATUS = constants.INS_GET_STATUS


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
