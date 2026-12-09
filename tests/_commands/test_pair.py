import hashlib

import pytest

from keycard._commands import pair
from keycard.crypto.generate_pairing_token import generate_pairing_token
from keycard.exceptions import InvalidResponseError

SECRET = b'\xAA' * 32
CLIENT_CHALLENGE = b'\x01' * 32
CARD_CHALLENGE = b'\x02' * 32
CARD_CRYPTOGRAM = hashlib.sha256(SECRET + CLIENT_CHALLENGE).digest()
SALT = b'\x03' * 32


def test_secret_keeps_32_bytes():
    assert pair.secret(SECRET) == SECRET


def test_secret_converts_a_passphrase():
    assert pair.secret('passphrase') == generate_pairing_token('passphrase')


@pytest.mark.parametrize('length', [0, 5, 31, 33])
def test_secret_must_be_32_bytes(length):
    with pytest.raises(ValueError, match='Shared secret must be 32 bytes'):
        pair.secret(bytes(length))


def test_answer_is_the_client_cryptogram():
    cryptogram = pair.answer(
        SECRET, CLIENT_CHALLENGE, CARD_CRYPTOGRAM + CARD_CHALLENGE)

    assert cryptogram == hashlib.sha256(SECRET + CARD_CHALLENGE).digest()


@pytest.mark.parametrize('length', [0, 10, 63, 65])
def test_answer_needs_a_64_byte_reply(length):
    with pytest.raises(
        InvalidResponseError,
        match='Unexpected response length'
    ):
        pair.answer(SECRET, CLIENT_CHALLENGE, bytes(length))


def test_answer_checks_the_card_cryptogram():
    with pytest.raises(InvalidResponseError, match='Card cryptogram mismatch'):
        pair.answer(SECRET, CLIENT_CHALLENGE, b'\xAB' * 32 + CARD_CHALLENGE)


def test_pairing_is_the_index_and_the_salted_key():
    index, key = pair.pairing(SECRET, b'\x05' + SALT)

    assert index == 5
    assert key == hashlib.sha256(SECRET + SALT).digest()


@pytest.mark.parametrize('length', [0, 10, 32, 34])
def test_pairing_needs_a_33_byte_reply(length):
    with pytest.raises(
        InvalidResponseError,
        match='Unexpected response length'
    ):
        pair.pairing(SECRET, bytes(length))
