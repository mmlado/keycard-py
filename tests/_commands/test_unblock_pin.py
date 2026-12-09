import contextlib
import pytest
from unittest.mock import Mock
from keycard.card_interface import CardInterface
from keycard._commands.unblock_pin import unblock_pin
from keycard.exceptions import (
    APDUError,
    KeyCardError,
    PUKBlockedError,
    WrongPUKError,
)
from keycard import constants

from tests.states import card_state


def test_unblock_pin_with_valid_str(card):
    puk = '123456789012'
    pin = '123456'
    unblock_pin(card, puk + pin)
    card.send_secure_apdu.assert_called_once_with(
        ins=constants.INS_UNBLOCK_PIN,
        data=(puk + pin).encode('utf-8')
    )


def test_unblock_pin_with_valid_bytes(card):
    data = b'123456789012123456'
    unblock_pin(card, data)
    card.send_secure_apdu.assert_called_once_with(
        ins=constants.INS_UNBLOCK_PIN,
        data=data
    )


@pytest.mark.parametrize('bad_input', [
    '12345678901212345',      # Too short
    '1234567890121234567',    # Too long
    b'12345678901212345',     # Too short (bytes)
    b'1234567890121234567',   # Too long (bytes)
])
def test_unblock_pin_invalid_length(card, bad_input):
    with pytest.raises(ValueError, match='exactly 18 digits'):
        unblock_pin(card, bad_input)


@pytest.mark.parametrize('bad_input', [
    '12345678901A123456',     # Non-digit in PUK
    '12345678901212345A',     # Non-digit in PIN
    'ABCDEFGHIJKL123456',     # All non-digits in PUK
    b'12345678901A123456',
    b'12345678901212345A',
])
def test_unblock_pin_invalid_digits(card, bad_input):
    with pytest.raises(ValueError, match='must be numeric digits'):
        unblock_pin(card, bad_input)

    card.send_secure_apdu.assert_not_called()


@pytest.mark.parametrize('sw,tries_left', [
    (0x63C2, 2),
    (0x63C4, 4),
], ids=['63C2', '63C4'])
def test_unblock_pin_wrong_puk_tells_the_tries_left(card, sw, tries_left):
    card.send_secure_apdu.side_effect = APDUError(sw)

    with pytest.raises(WrongPUKError) as error:
        unblock_pin(card, b'000000000000123456')

    assert not isinstance(error.value, PUKBlockedError)
    assert error.value.sw == sw
    assert error.value.tries_left == tries_left


def test_unblock_pin_blocked_puk(card):
    card.send_secure_apdu.side_effect = APDUError(0x63C0)

    with pytest.raises(PUKBlockedError, match='PUK is blocked') as error:
        unblock_pin(card, b'000000000000123456')

    assert isinstance(error.value, KeyCardError)
    assert isinstance(error.value, WrongPUKError)
    assert error.value.sw == 0x63C0
    assert error.value.tries_left == 0


def test_puk_blocked_error_needs_no_status_word():
    error = PUKBlockedError()

    assert (error.sw, error.tries_left) == (0x63C0, 0)
    assert str(error) == 'PUK is blocked'


@pytest.mark.parametrize('sw', [None, 0x63C4, 0x63C0, 0x6985], ids=[
    'unblocked', 'wrong_puk', 'blocked', 'pin_not_blocked',
])
def test_unblock_pin_writes_nothing_to_the_card(sw):
    # spec_set, not spec: a write to the card raises AttributeError.
    card = Mock(spec_set=CardInterface)
    card.state = card_state()
    if sw is not None:
        card.send_secure_apdu.side_effect = APDUError(sw)

    with contextlib.suppress(APDUError):
        unblock_pin(card, b'123456789012123456')

    assert card.state.is_pin_verified
    assert (card.state.pin_tries_left, card.state.puk_tries_left) == (
        None, None)


def test_unblock_pin_other_error_is_not_a_wrong_puk(card):
    card.send_secure_apdu.side_effect = APDUError(0x6985)

    with pytest.raises(APDUError) as error:
        unblock_pin(card, b'123456789012123456')

    assert not isinstance(error.value, WrongPUKError)
    assert error.value.sw == 0x6985
