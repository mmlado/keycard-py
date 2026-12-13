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


ARABIC_INDIC_DIGITS = '\u0661\u0662\u0663\u0664\u0665\u0666'


@pytest.mark.parametrize('rule,value', [
    (credentials.pin, '123456'),
    (credentials.puk, '123456789012'),
], ids=['pin', 'puk'])
def test_a_pin_or_puk_is_encoded_as_ascii(rule, value):
    assert rule(value) == value.encode('ascii')


@pytest.mark.parametrize('value', [
    '12345', '1234567', '12345a', ARABIC_INDIC_DIGITS, '',
], ids=['5-digits', '7-digits', 'letter', 'arabic-indic', 'empty'])
def test_a_pin_must_be_6_ascii_digits(value):
    with pytest.raises(ValueError, match='^PIN must be 6 digits$'):
        credentials.pin(value)


@pytest.mark.parametrize('value', [
    '12345678901', '1234567890123', '12345678901a', ARABIC_INDIC_DIGITS * 2,
], ids=['11-digits', '13-digits', 'letter', 'arabic-indic'])
def test_a_puk_must_be_12_ascii_digits(value):
    with pytest.raises(ValueError, match='^PUK must be 12 digits$'):
        credentials.puk(value)


@pytest.mark.parametrize('rule,value,message', [
    (credentials.pin, b'123456', 'PIN must be a string'),
    (credentials.pin, 123456, 'PIN must be a string'),
    (credentials.puk, b'123456789012', 'PUK must be a string'),
], ids=['pin-bytes', 'pin-int', 'puk-bytes'])
def test_a_pin_or_puk_must_be_a_string(rule, value, message):
    with pytest.raises(TypeError, match=message):
        rule(value)


def test_puk_and_pin_joins_the_two():
    assert credentials.puk_and_pin(
        '123456789012', '123456') == b'123456789012123456'


@pytest.mark.parametrize('puk,new_pin,message', [
    ('123456789012', '12345', 'PIN must be 6 digits'),
    ('123456789012', '1234567', 'PIN must be 6 digits'),
    ('12345678901', '1234567', 'PUK must be 12 digits'),
    ('1234567890123', '12345', 'PUK must be 12 digits'),
    ('12345678901A', '123456', 'PUK must be 12 digits'),
    ('ABCDEFGHIJKL', '123456', 'PUK must be 12 digits'),
    ('123456789012', '12345A', 'PIN must be 6 digits'),
])
def test_puk_and_pin_checks_each(puk, new_pin, message):
    with pytest.raises(ValueError, match=message):
        credentials.puk_and_pin(puk, new_pin)


@pytest.mark.parametrize('puk,new_pin,message', [
    (b'123456789012', b'123456', 'PUK must be a string'),
    ('123456789012', b'123456', 'PIN must be a string'),
], ids=['bytes', 'mixed'])
def test_puk_and_pin_must_be_strings(puk, new_pin, message):
    with pytest.raises(TypeError, match=message):
        credentials.puk_and_pin(puk, new_pin)


@pytest.mark.parametrize('pin_type,value', [
    (constants.PinType.USER, '123456'),
    (constants.PinType.PUK, '123456789012'),
], ids=['pin', 'puk'])
def test_new_secret_encodes_a_pin_or_puk(pin_type, value):
    assert credentials.new_secret(pin_type, value) == value.encode('ascii')


@pytest.mark.parametrize('pin_type,value,message', [
    (constants.PinType.USER, '12345', 'PIN must be 6 digits'),
    (constants.PinType.USER, '12345a', 'PIN must be 6 digits'),
    (constants.PinType.PUK, '1234567890', 'PUK must be 12 digits'),
    (constants.PinType.PUK, '12345678901a', 'PUK must be 12 digits'),
], ids=['pin-length', 'pin-letter', 'puk-length', 'puk-letter'])
def test_new_secret_checks_the_pin_or_puk(pin_type, value, message):
    with pytest.raises(ValueError, match=message):
        credentials.new_secret(pin_type, value)


@pytest.mark.parametrize('pin_type,value,message', [
    (constants.PinType.USER, b'123456', 'PIN must be a string'),
    (constants.PinType.PUK, b'123456789012', 'PUK must be a string'),
], ids=['pin', 'puk'])
def test_new_secret_refuses_a_pin_or_puk_as_bytes(pin_type, value, message):
    with pytest.raises(TypeError, match=message):
        credentials.new_secret(pin_type, value)


def test_new_secret_converts_a_pairing_passphrase():
    assert credentials.new_secret(
        constants.PinType.PAIRING, 'pairingtoken'
    ) == generate_pairing_token('pairingtoken')


def test_new_secret_pairing_secret_must_be_32_bytes():
    with pytest.raises(ValueError, match='^Pairing secret must be 32 bytes$'):
        credentials.new_secret(constants.PinType.PAIRING, b'a' * 31)


def test_pairing_secret_keeps_32_bytes():
    assert credentials.pairing_secret(b'\xAA' * 32) == b'\xAA' * 32


def test_pairing_secret_converts_a_passphrase():
    assert credentials.pairing_secret('passphrase') == (
        generate_pairing_token('passphrase'))


@pytest.mark.parametrize('length', [0, 5, 31, 33])
def test_pairing_secret_must_be_32_bytes(length):
    with pytest.raises(ValueError, match='^Pairing secret must be 32 bytes$'):
        credentials.pairing_secret(bytes(length))
