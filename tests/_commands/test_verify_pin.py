import contextlib
import pytest
from unittest.mock import Mock
from keycard.card_interface import CardInterface
from keycard._commands.verify_pin import verify_pin
from keycard.exceptions import (
    APDUError,
    KeyCardError,
    PINBlockedError,
    WrongPINError,
)
from keycard import constants

from tests.states import card_state


def test_verify_pin_success(card):
    assert verify_pin(card, '1234') is True
    card.send_secure_apdu.assert_called_once_with(
        ins=constants.INS_VERIFY_PIN,
        data=b'1234'
    )


def test_verify_pin_incorrect_but_allowed(card):
    card.send_secure_apdu.side_effect = APDUError(0x63C2)

    with pytest.raises(WrongPINError) as error:
        verify_pin(card, '0000')

    assert not isinstance(error.value, PINBlockedError)
    assert error.value.sw == 0x63C2


def test_verify_pin_wrong_tells_the_tries_left(card):
    card.send_secure_apdu.side_effect = APDUError(0x63C2)

    with pytest.raises(WrongPINError) as error:
        verify_pin(card, '0000')

    assert error.value.tries_left == 2


@pytest.mark.parametrize('sw', [None, 0x63C2, 0x63C0, 0x6A80], ids=[
    'right_pin', 'wrong_pin', 'blocked', 'other_error',
])
def test_verify_pin_writes_nothing_to_the_card(sw):
    # spec_set, not spec: a write to the card raises AttributeError.
    card = Mock(spec_set=CardInterface)
    card.state = card_state()
    if sw is not None:
        card.send_secure_apdu.side_effect = APDUError(sw)

    with contextlib.suppress(APDUError):
        verify_pin(card, '1234')

    assert card.state.is_pin_verified
    assert (card.state.pin_tries_left, card.state.puk_tries_left) == (
        None, None)


def test_verify_pin_blocked(card):
    card.send_secure_apdu.side_effect = APDUError(0x63C0)
    with pytest.raises(PINBlockedError, match='PIN is blocked') as error:
        verify_pin(card, '0000')
    assert isinstance(error.value, KeyCardError)
    assert isinstance(error.value, WrongPINError)
    assert error.value.sw == 0x63C0
    assert error.value.tries_left == 0


def test_pin_blocked_error_needs_no_status_word():
    error = PINBlockedError()

    assert (error.sw, error.tries_left) == (0x63C0, 0)
    assert str(error) == 'PIN is blocked'


def test_verify_pin_other_apdu_error(card):
    card.send_secure_apdu.side_effect = APDUError(0x6A80)
    with pytest.raises(APDUError) as error:
        verify_pin(card, '0000')
    assert not isinstance(error.value, WrongPINError)
