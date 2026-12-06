import sys
from unittest.mock import patch

import pytest

from keycard import constants
from keycard.commands.ident import ident
from keycard.exceptions import UnsupportedByAppletError

from tests.states import card_state

CHALLENGE = bytes(range(32))


@pytest.fixture
def parse():
    ident_module = sys.modules['keycard.commands.ident']
    with patch.object(ident_module, 'parse', return_value=b'ca key') as parse:
        yield parse


def test_ident_in_clear_without_a_channel(card, parse):
    card.state = card_state(version=(3, 2), channel=False, pin=False)

    assert ident(card, CHALLENGE) == b'ca key'

    card.send_apdu.assert_called_once_with(
        ins=constants.INS_IDENT, data=CHALLENGE)
    card.send_secure_apdu.assert_not_called()
    parse.assert_called_once_with(CHALLENGE, card.send_apdu.return_value)


def test_ident_through_an_open_channel(card, parse):
    card.state = card_state(version=(3, 2), channel=True)

    assert ident(card, CHALLENGE) == b'ca key'

    card.send_secure_apdu.assert_called_once_with(
        ins=constants.INS_IDENT, data=CHALLENGE)
    card.send_apdu.assert_not_called()
    parse.assert_called_once_with(
        CHALLENGE, card.send_secure_apdu.return_value)


@pytest.mark.parametrize('channel_open', [True, False])
def test_ident_raises_on_secure_channel_v2(card, parse, channel_open):
    card.state = card_state(version=(4, 0), channel=channel_open)

    with pytest.raises(UnsupportedByAppletError, match='identity_certificate'):
        ident(card, CHALLENGE)

    card.send_apdu.assert_not_called()
    card.send_secure_apdu.assert_not_called()
