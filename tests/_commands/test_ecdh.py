import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PublicFormat,
)

from keycard import constants
from keycard._commands.ecdh import ecdh
from keycard.exceptions import InvalidResponseError, PINNotVerifiedError
from keycard.parsing.keypath import KeyPath

from tests.states import card_state

PEER = ec.derive_private_key(1, ec.SECP256K1()).public_key()
PUBLIC_KEY = PEER.public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)
COMPRESSED = PEER.public_bytes(Encoding.X962, PublicFormat.CompressedPoint)
X_ONLY = PUBLIC_KEY[1:33]
PATH = "m/44'/1237'/0'/0/0"
SECRET = b'\x22' * 32


@pytest.fixture
def card(card):
    card.state = card_state(version=(4, 0))
    return card


def test_ecdh(card):
    card.send_secure_apdu.return_value = SECRET

    assert ecdh(card, PUBLIC_KEY, PATH) == SECRET

    card.send_secure_apdu.assert_called_once_with(
        ins=constants.INS_ECDH,
        p1=0x01,
        data=PUBLIC_KEY + KeyPath(PATH).data
    )


@pytest.mark.parametrize('public_key', [COMPRESSED, X_ONLY])
def test_ecdh_sends_uncompressed_peer_key(card, public_key):
    card.send_secure_apdu.return_value = SECRET

    assert ecdh(card, public_key, PATH) == SECRET

    card.send_secure_apdu.assert_called_once_with(
        ins=constants.INS_ECDH,
        p1=0x01,
        data=PUBLIC_KEY + KeyPath(PATH).data
    )


@pytest.mark.parametrize('public_key', [
    PUBLIC_KEY[:-1],
    PUBLIC_KEY + b'\x00',
    X_ONLY[:-1],
    b'\x04' + bytes(64),
    b'\x02' + b'\xff' * 32,
])
def test_ecdh_rejects_invalid_public_key(card, public_key):
    with pytest.raises(ValueError):
        ecdh(card, public_key, PATH)
    card.send_secure_apdu.assert_not_called()


@pytest.mark.parametrize('path', ["../0/0", "./0", "44'/1237'/0'/0/0"])
def test_ecdh_rejects_relative_path(card, path):
    with pytest.raises(ValueError, match='start at m'):
        ecdh(card, PUBLIC_KEY, path)
    card.send_secure_apdu.assert_not_called()


def test_ecdh_rejects_short_response(card):
    card.send_secure_apdu.return_value = SECRET[:31]

    with pytest.raises(InvalidResponseError, match='32-byte'):
        ecdh(card, PUBLIC_KEY, PATH)


def test_ecdh_requires_pin(card):
    card.state = card_state(version=(4, 0), pin=False)

    with pytest.raises(PINNotVerifiedError, match='PIN'):
        ecdh(card, PUBLIC_KEY, PATH)
