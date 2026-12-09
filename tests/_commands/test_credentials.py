import pytest

from keycard import constants
from keycard._commands import credentials
from keycard.crypto.generate_pairing_token import generate_pairing_token
from keycard.exceptions import (
    APDUError,
    KeyCardError,
    PINBlockedError,
    PUKBlockedError,
    WrongPINError,
    WrongPUKError,
)


@pytest.mark.parametrize('wrong,blocked', [
    (WrongPINError, PINBlockedError),
    (WrongPUKError, PUKBlockedError),
], ids=['pin', 'puk'])
@pytest.mark.parametrize('sw,tries_left', [
    (0x63C2, 2),
    (0x63C4, 4),
], ids=['63C2', '63C4'])
def test_wrong_secret_tells_the_tries_left(wrong, blocked, sw, tries_left):
    error = credentials.wrong_secret(APDUError(sw), wrong, blocked)

    assert type(error) is wrong
    assert error.sw == sw
    assert error.tries_left == tries_left


@pytest.mark.parametrize('wrong,blocked,message', [
    (WrongPINError, PINBlockedError, 'PIN is blocked'),
    (WrongPUKError, PUKBlockedError, 'PUK is blocked'),
], ids=['pin', 'puk'])
def test_wrong_secret_with_no_tries_left_is_blocked(wrong, blocked, message):
    error = credentials.wrong_secret(APDUError(0x63C0), wrong, blocked)

    assert type(error) is blocked
    assert isinstance(error, wrong)
    assert isinstance(error, KeyCardError)
    assert str(error) == message
    assert error.sw == 0x63C0
    assert error.tries_left == 0


@pytest.mark.parametrize('wrong,blocked', [
    (WrongPINError, PINBlockedError),
    (WrongPUKError, PUKBlockedError),
], ids=['pin', 'puk'])
@pytest.mark.parametrize('sw', [0x6A80, 0x6985])
def test_wrong_secret_returns_another_error_unchanged(wrong, blocked, sw):
    error = APDUError(sw)

    assert credentials.wrong_secret(error, wrong, blocked) is error


def test_pin_blocked_error_needs_no_status_word():
    error = PINBlockedError()

    assert (error.sw, error.tries_left) == (0x63C0, 0)
    assert str(error) == 'PIN is blocked'


def test_puk_blocked_error_needs_no_status_word():
    error = PUKBlockedError()

    assert (error.sw, error.tries_left) == (0x63C0, 0)
    assert str(error) == 'PUK is blocked'


@pytest.mark.parametrize('puk,new_pin', [
    ('123456789012', '123456'),
    (b'123456789012', b'123456'),
    ('123456789012', b'123456'),
], ids=['str', 'bytes', 'mixed'])
def test_puk_and_pin_joins_the_two(puk, new_pin):
    assert credentials.puk_and_pin(puk, new_pin) == b'123456789012123456'


@pytest.mark.parametrize('puk,new_pin', [
    ('123456789012', '12345'),
    ('123456789012', '1234567'),
    (b'123456789012', b'12345'),
    (b'123456789012', b'1234567'),
])
def test_puk_and_pin_must_be_18_digits(puk, new_pin):
    with pytest.raises(ValueError, match='exactly 18 digits'):
        credentials.puk_and_pin(puk, new_pin)


@pytest.mark.parametrize('puk,new_pin', [
    ('12345678901A', '123456'),
    ('123456789012', '12345A'),
    ('ABCDEFGHIJKL', '123456'),
    (b'12345678901A', b'123456'),
    (b'123456789012', b'12345A'),
])
def test_puk_and_pin_must_be_digits(puk, new_pin):
    with pytest.raises(ValueError, match='must be numeric digits'):
        credentials.puk_and_pin(puk, new_pin)


@pytest.mark.parametrize('pin_type,value', [
    (constants.PinType.USER, '123456'),
    (constants.PinType.USER, b'123456'),
    (constants.PinType.PUK, '123456789012'),
    (constants.PinType.PUK, b'123456789012'),
], ids=['pin-str', 'pin-bytes', 'puk-str', 'puk-bytes'])
def test_new_secret_encodes_a_pin_or_puk(pin_type, value):
    expected = value.encode('utf-8') if isinstance(value, str) else value

    assert credentials.new_secret(pin_type, value) == expected


@pytest.mark.parametrize('pin_type,value,message', [
    (constants.PinType.USER, '12345', 'User PIN must be exactly 6 digits.'),
    (constants.PinType.USER, b'12345', 'User PIN must be exactly 6 digits.'),
    (constants.PinType.PUK, '1234567890', 'PUK must be exactly 12 digits.'),
    (constants.PinType.PUK, b'1234567890', 'PUK must be exactly 12 digits.'),
], ids=['pin-str', 'pin-bytes', 'puk-str', 'puk-bytes'])
def test_new_secret_checks_the_length(pin_type, value, message):
    with pytest.raises(ValueError, match=message):
        credentials.new_secret(pin_type, value)


def test_new_secret_converts_a_pairing_passphrase():
    assert credentials.new_secret(
        constants.PinType.PAIRING, 'pairingtoken'
    ) == generate_pairing_token('pairingtoken')


def test_new_secret_keeps_a_32_byte_pairing_secret():
    secret = b'a' * 32

    assert credentials.new_secret(constants.PinType.PAIRING, secret) == secret


def test_new_secret_pairing_secret_must_be_32_bytes():
    with pytest.raises(ValueError, match='Pairing secret must be 32 bytes.'):
        credentials.new_secret(constants.PinType.PAIRING, b'a' * 31)
