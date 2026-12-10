import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PublicFormat,
)

from keycard._commands.init import init_data
from keycard.crypto.generate_pairing_token import generate_pairing_token
from keycard.exceptions import NotSelectedError
from keycard.secure_channel import SecureChannelVersion
from keycard.secure_channel.v1 import cbc_decrypt

PIN = '123456'
PUK = '123456789012'
CREDENTIALS = b'123456123456789012'
PAIRING_SECRET = b'abcdefgh'
CARD_KEY = ec.derive_private_key(0x1234, ec.SECP256K1())
CARD_PUBLIC_KEY = CARD_KEY.public_key().public_bytes(
    Encoding.X962, PublicFormat.UncompressedPoint)

V1 = SecureChannelVersion.V1
V2 = SecureChannelVersion.V2


def v1_data(pairing_secret=PAIRING_SECRET, **limits):
    limits.setdefault('card_public_key', CARD_PUBLIC_KEY)
    return init_data(V1, PIN, PUK, pairing_secret, **limits)


def card_reads(data):
    """Decrypts INIT data as a 3.x card does."""
    key_length = data[0]
    ephemeral = ec.EllipticCurvePublicKey.from_encoded_point(
        ec.SECP256K1(), data[1:1 + key_length])
    iv = data[1 + key_length:17 + key_length]
    secret = CARD_KEY.exchange(ec.ECDH(), ephemeral)
    return cbc_decrypt(secret, iv, data[17 + key_length:])


def test_v1_data_is_encrypted_to_the_card_key():
    data = v1_data()

    assert data[0] == 65 and data[1] == 0x04
    assert card_reads(data) == CREDENTIALS + PAIRING_SECRET


def test_v1_data_is_encrypted_afresh_each_time():
    assert v1_data()[1:] != v1_data()[1:]


def test_v1_data_appends_limits_and_alt_pin():
    data = v1_data(pin_retries=5, puk_retries=10, alt_pin='654321')

    assert card_reads(data) == (
        CREDENTIALS + PAIRING_SECRET + b'\x05\x0a654321')


def test_v1_data_takes_ten_pin_retries():
    data = v1_data(pin_retries=10)

    assert card_reads(data) == CREDENTIALS + PAIRING_SECRET + b'\x0a\x05'


def test_v1_data_converts_a_passphrase():
    data = v1_data('KeycardTest')

    assert card_reads(data) == (
        CREDENTIALS + generate_pairing_token('KeycardTest'))


@pytest.mark.parametrize('secret_length', [10, 128])
def test_v1_data_fits_one_apdu(secret_length):
    data = v1_data(b'x' * secret_length)

    assert len(data) <= 255
    assert card_reads(data) == CREDENTIALS + b'x' * secret_length


@pytest.mark.parametrize('secret_length', [160, 240])
def test_v1_data_too_long_for_one_apdu_raises(secret_length):
    with pytest.raises(ValueError, match='^Data too long for single APDU$'):
        v1_data(b'x' * secret_length)


def test_v1_data_requires_pairing_secret():
    with pytest.raises(
            ValueError, match='^Secure Channel V1 cards need a pairing '
            'secret$'):
        v1_data(None)


def test_v1_data_requires_the_card_public_key():
    with pytest.raises(
            NotSelectedError,
            match='^Card not selected or missing public key$'):
        v1_data(card_public_key=None)


def test_v1_data_checks_the_pairing_secret_before_the_pin():
    with pytest.raises(ValueError, match='need a pairing secret'):
        init_data(V1, '12345', PUK, None, card_public_key=CARD_PUBLIC_KEY)


def test_v1_data_checks_the_credentials_before_the_card_public_key():
    with pytest.raises(ValueError, match='^PIN must be 6 digits$'):
        init_data(V1, '12345', PUK, PAIRING_SECRET)


def test_v1_data_checks_the_credentials_before_the_length():
    with pytest.raises(ValueError, match='^PIN must be 6 digits$'):
        init_data(
            V1, '12345', PUK, b'x' * 240, card_public_key=CARD_PUBLIC_KEY)


def test_v2_data_is_the_credentials():
    assert init_data(V2, PIN, PUK) == CREDENTIALS


def test_v2_data_appends_limits_and_alt_pin():
    data = init_data(
        V2, PIN, PUK, pin_retries=5, puk_retries=10, alt_pin='654321')

    assert data == CREDENTIALS + b'\x05\x0a654321'


def test_v2_data_takes_six_pin_retries():
    assert init_data(V2, PIN, PUK, pin_retries=6) == (
        CREDENTIALS + b'\x06\x05')


def test_v2_data_applies_the_defaults_for_an_alt_pin_alone():
    assert init_data(V2, PIN, PUK, alt_pin='654321') == (
        CREDENTIALS + b'\x03\x05654321')


def test_v2_data_needs_no_card_public_key():
    assert init_data(V2, PIN, PUK, card_public_key=None) == CREDENTIALS


def test_v2_data_rejects_pairing_secret():
    with pytest.raises(
            ValueError,
            match='^Secure Channel V2 cards do not use a pairing secret$'):
        init_data(V2, PIN, PUK, PAIRING_SECRET)


def test_v2_data_checks_the_pairing_secret_before_the_pin():
    with pytest.raises(ValueError, match='do not use a pairing secret'):
        init_data(V2, '12345', PUK, PAIRING_SECRET)


@pytest.mark.parametrize('pin_retries', [7, 10])
def test_v2_data_rejects_more_than_six_pin_retries(pin_retries):
    with pytest.raises(
            ValueError, match='^pin_retries must be between 2 and 6$'):
        init_data(V2, PIN, PUK, pin_retries=pin_retries)


@pytest.mark.parametrize('version', [V1, V2], ids=['v1', 'v2'])
@pytest.mark.parametrize('limits,message', [
    ({'pin_retries': 11}, '^pin_retries must be between 2 and'),
    ({'pin_retries': 1}, '^pin_retries must be between 2 and'),
    ({'puk_retries': 2}, '^puk_retries must be between 3 and 12$'),
    ({'puk_retries': 13}, '^puk_retries must be between 3 and 12$'),
    ({'alt_pin': '12345'}, '^Alternate PIN must be 6 digits$'),
    ({'alt_pin': '12345a'}, '^Alternate PIN must be 6 digits$'),
])
def test_data_checks_the_parameters(version, limits, message):
    secret = PAIRING_SECRET if version == V1 else None

    with pytest.raises(ValueError, match=message):
        init_data(
            version, PIN, PUK, secret, card_public_key=CARD_PUBLIC_KEY,
            **limits)


def test_data_checks_the_retries_before_the_alt_pin():
    with pytest.raises(ValueError, match='^puk_retries'):
        init_data(V2, PIN, PUK, puk_retries=2, alt_pin='12345')


@pytest.mark.parametrize('pin,puk,error,message', [
    ('12345', '1234567890123', ValueError, '^PIN must be 6 digits$'),
    ('12345a', PUK, ValueError, '^PIN must be 6 digits$'),
    (PIN, '12345678901', ValueError, '^PUK must be 12 digits$'),
    (b'123456', PUK, TypeError, '^PIN must be a string$'),
    (PIN, b'123456789012', TypeError, '^PUK must be a string$'),
], ids=['split', 'pin-letter', 'puk-length', 'pin-bytes', 'puk-bytes'])
@pytest.mark.parametrize('version', [V1, V2], ids=['v1', 'v2'])
def test_data_checks_pin_and_puk(version, pin, puk, error, message):
    secret = PAIRING_SECRET if version == V1 else None

    with pytest.raises(error, match=message):
        init_data(
            version, pin, puk, secret, card_public_key=CARD_PUBLIC_KEY)


def test_data_refuses_an_alternate_pin_as_bytes():
    with pytest.raises(TypeError, match='^Alternate PIN must be a string$'):
        init_data(V2, PIN, PUK, alt_pin=b'654321')
