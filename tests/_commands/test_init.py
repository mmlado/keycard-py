import importlib
from unittest.mock import MagicMock, patch

import pytest

from keycard import constants
from keycard._commands.init import init
from keycard.exceptions import APDUError

from tests.states import card_state

PIN = '123456'
PUK = '123456789012'
CREDENTIALS = b'123456123456789012'
PAIRING_SECRET = b'abcdefgh'
CARD_PUBLIC_KEY = b'\x04' + b'\x00' * 64

v1_module = importlib.import_module('keycard.secure_channel.v1')


@pytest.fixture
def v1_crypto():
    with (
        patch.object(v1_module, 'urandom', return_value=bytes(16)),
        patch.object(
            v1_module, 'cbc_encrypt',
            side_effect=lambda key, iv, pt: b'\xAA' * len(pt)
        ),
        patch.object(
            v1_module, 'generate_key_pair',
            return_value=(MagicMock(), b'\x01' * 65)
        ),
        patch.object(
            v1_module, 'ecdh_shared_secret',
            return_value=b'\xBB' * 32
        ),
    ):
        yield


def v1_initialize(card, pairing_secret=PAIRING_SECRET, **limits):
    card.state = card_state(
        version=(3, 2), initialized=False, channel=False, pin=False,
        ecc_public_key=CARD_PUBLIC_KEY)
    init(card, PIN, PUK, pairing_secret, **limits)


def test_v1_initialize_sends_encrypted_credentials(card, v1_crypto):
    v1_initialize(card)

    card.send_apdu.assert_called_once_with(
        ins=constants.INS_INIT,
        data=bytes.fromhex(
            '4101010101010101010101010101010101010101010101010101010'
            '1010101010101010101010101010101010101010101010101010101'
            '010101010101010101010100000000000000000000000000000000'
            'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa')
    )


def test_v1_initialize_appends_limits_and_alt_pin(card, v1_crypto):
    with patch.object(v1_module, 'cbc_encrypt') as encrypt:
        encrypt.return_value = b''
        v1_initialize(card, pin_retries=5, puk_retries=10, alt_pin='654321')

    plaintext = encrypt.call_args.args[2]
    assert plaintext == CREDENTIALS + PAIRING_SECRET + b'\x05\x0a654321'


@pytest.mark.parametrize('secret_length', [10, 240])
def test_v1_initialize_data_length(card, v1_crypto, secret_length):
    pairing_secret = b'x' * secret_length

    if 1 + 65 + 16 + 18 + secret_length > 255:
        with pytest.raises(ValueError, match='Data too long'):
            v1_initialize(card, pairing_secret)
    else:
        v1_initialize(card, pairing_secret)
        assert card.send_apdu.call_count == 1


def test_v1_initialize_requires_pairing_secret(card):
    with pytest.raises(ValueError, match='pairing secret'):
        v1_initialize(card, None)


def test_v1_initialize_apdu_error(card, v1_crypto):
    card.send_apdu.side_effect = APDUError(0x6A84)

    with pytest.raises(APDUError) as excinfo:
        v1_initialize(card)

    assert excinfo.value.sw == 0x6A84


def v2_initialize(card, pairing_secret=None, channel=False, **limits):
    card.state = card_state(
        version=(4, 0), initialized=False, channel=channel, pin=False)
    init(card, PIN, PUK, pairing_secret, **limits)


def test_v2_initialize_opens_channel_and_sends_init(card):
    v2_initialize(card, pin_retries=5, puk_retries=10, alt_pin='654321')

    card.open_secure_channel.assert_called_once_with()
    card.send_secure_apdu.assert_called_once_with(
        ins=constants.INS_INIT,
        data=CREDENTIALS + b'\x05\x0a654321')


def test_v2_initialize_uses_open_channel(card):
    v2_initialize(card, channel=True)

    card.open_secure_channel.assert_not_called()
    card.send_secure_apdu.assert_called_once_with(
        ins=constants.INS_INIT, data=CREDENTIALS)


def test_v2_initialize_rejects_pairing_secret(card):
    with pytest.raises(ValueError, match='pairing secret'):
        v2_initialize(card, PAIRING_SECRET)

    card.open_secure_channel.assert_not_called()


@pytest.mark.parametrize('pin_retries', [7, 10])
def test_v2_initialize_rejects_more_than_six_pin_retries(card, pin_retries):
    with pytest.raises(ValueError, match='between 2 and 6'):
        v2_initialize(card, pin_retries=pin_retries)

    card.open_secure_channel.assert_not_called()
    card.send_secure_apdu.assert_not_called()


def test_v2_initialize_sends_six_pin_retries(card):
    v2_initialize(card, channel=True, pin_retries=6)

    card.send_secure_apdu.assert_called_once_with(
        ins=constants.INS_INIT, data=CREDENTIALS + b'\x06\x05')


def test_v1_initialize_sends_ten_pin_retries(card, v1_crypto):
    with patch.object(v1_module, 'cbc_encrypt') as encrypt:
        encrypt.return_value = b''
        v1_initialize(card, pin_retries=10)

    plaintext = encrypt.call_args.args[2]
    assert plaintext == CREDENTIALS + PAIRING_SECRET + b'\x0a\x05'


@pytest.mark.parametrize('limits,message', [
    ({'pin_retries': 11}, 'pin_retries'),
    ({'pin_retries': 1}, 'pin_retries'),
    ({'puk_retries': 2}, 'puk_retries'),
    ({'puk_retries': 13}, 'puk_retries'),
    ({'alt_pin': '12345'}, '^Alternate PIN must be 6 digits$'),
    ({'alt_pin': '12345a'}, '^Alternate PIN must be 6 digits$'),
])
def test_initialize_validates_parameters_before_sending(card, limits, message):
    with pytest.raises(ValueError, match=message):
        v2_initialize(card, **limits)

    card.open_secure_channel.assert_not_called()
    card.send_secure_apdu.assert_not_called()


@pytest.mark.parametrize('pin,puk,error,message', [
    ('12345', '1234567890123', ValueError, '^PIN must be 6 digits$'),
    ('12345a', PUK, ValueError, '^PIN must be 6 digits$'),
    (PIN, '12345678901', ValueError, '^PUK must be 12 digits$'),
    (b'123456', PUK, TypeError, '^PIN must be a string$'),
    (PIN, b'123456789012', TypeError, '^PUK must be a string$'),
], ids=['split', 'pin-letter', 'puk-length', 'pin-bytes', 'puk-bytes'])
@pytest.mark.parametrize('version', [(3, 2), (4, 0)], ids=['v1', 'v2'])
def test_initialize_checks_pin_and_puk_before_sending(
        card, version, pin, puk, error, message):
    card.state = card_state(
        version=version, initialized=False, channel=False, pin=False,
        ecc_public_key=CARD_PUBLIC_KEY)
    secret = PAIRING_SECRET if version < (4, 0) else None

    with pytest.raises(error, match=message):
        init(card, pin, puk, secret)

    card.open_secure_channel.assert_not_called()
    card.send_apdu.assert_not_called()
    card.send_secure_apdu.assert_not_called()


def test_initialize_refuses_an_alternate_pin_as_bytes(card):
    with pytest.raises(TypeError, match='^Alternate PIN must be a string$'):
        v2_initialize(card, alt_pin=b'654321')
