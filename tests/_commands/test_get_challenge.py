import pytest

from keycard import constants
from keycard._commands.get_challenge import get_challenge
from keycard.exceptions import InvalidResponseError, SecureChannelNotOpenError

from tests.states import card_state


@pytest.mark.parametrize('version', [(3, 2), (4, 0)])
@pytest.mark.parametrize('length', [1, 32, 245])
def test_get_challenge_inside_secure_channel(card, version, length):
    card.state = card_state(version=version, channel=True)
    card.send_secure_apdu.return_value = bytes(length)

    assert get_challenge(card, length) == bytes(length)

    card.send_secure_apdu.assert_called_once_with(
        ins=constants.INS_GET_CHALLENGE, p1=length)
    card.send_apdu.assert_not_called()


@pytest.mark.parametrize('length', [1, 255])
def test_get_challenge_without_channel_on_v1(card, length):
    card.state = card_state(version=(3, 2), channel=False, pin=False)
    card.send_apdu.return_value = bytes(length)

    assert get_challenge(card, length) == bytes(length)

    card.send_apdu.assert_called_once_with(
        ins=constants.INS_GET_CHALLENGE, p1=length)
    card.send_secure_apdu.assert_not_called()


def test_get_challenge_requires_secure_channel_on_v2(card):
    card.state = card_state(version=(4, 0), channel=False, pin=False)

    with pytest.raises(SecureChannelNotOpenError, match='Secure Channel'):
        get_challenge(card, 32)

    card.send_apdu.assert_not_called()
    card.send_secure_apdu.assert_not_called()


@pytest.mark.parametrize('length', [0, 256, -1])
def test_get_challenge_rejects_length(card, length):
    card.state = card_state(channel=True)

    with pytest.raises(ValueError, match='between 1 and 255'):
        get_challenge(card, length)

    card.send_secure_apdu.assert_not_called()


def test_get_challenge_rejects_short_response(card):
    card.state = card_state(version=(4, 0), channel=True)
    card.send_secure_apdu.return_value = bytes(31)

    with pytest.raises(InvalidResponseError, match='Expected 32'):
        get_challenge(card, 32)
