import pytest
from keycard.commands.verify_pin import verify_pin
from keycard.exceptions import APDUError, KeyCardError, PINBlockedError
from keycard import constants


def test_verify_pin_success(card):
    assert verify_pin(card, '1234') is True
    card.send_secure_apdu.assert_called_once_with(
        ins=constants.INS_VERIFY_PIN,
        data=b'1234'
    )


def test_verify_pin_incorrect_but_allowed(card):
    card.send_secure_apdu.side_effect = APDUError(0x63C2)
    assert verify_pin(card, '0000') is False


def test_verify_pin_wrong_tells_the_tries_left(card):
    card.send_secure_apdu.side_effect = APDUError(0x63C2)

    verify_pin(card, '0000')

    assert card.pin_tries_left == 2


def test_verify_pin_right_forgets_the_tries_left(card):
    card.pin_tries_left = 2

    verify_pin(card, '1234')

    assert card.pin_tries_left is None


def test_verify_pin_blocked(card):
    card.send_secure_apdu.side_effect = APDUError(0x63C0)
    with pytest.raises(PINBlockedError, match='PIN is blocked') as error:
        verify_pin(card, '0000')
    assert isinstance(error.value, KeyCardError)
    assert error.value.sw == 0x63C0
    assert card.pin_tries_left == 0


def test_verify_pin_other_apdu_error(card):
    card.send_secure_apdu.side_effect = APDUError(0x6A80)
    with pytest.raises(APDUError):
        verify_pin(card, '0000')
