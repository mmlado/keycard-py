import copy
import os
from hashlib import sha256

import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PublicFormat,
)

from keycard import constants
from keycard.constants import DerivationOption, LoadKeyType
from keycard.exceptions import APDUError

pytestmark = [pytest.mark.card, pytest.mark.destructive]

CHAIN_CODE = bytes(range(32))


def public_key(private_key):
    key = ec.derive_private_key(
        int.from_bytes(private_key, 'big'), ec.SECP256K1())
    return key.public_key().public_bytes(
        Encoding.X962, PublicFormat.UncompressedPoint)


def derives(keycard):
    try:
        keycard.export_key(DerivationOption.DERIVE, True, 'm/0')
    except APDUError as error:
        assert error.sw == 0x6985
        return False
    return True


def left_after_template(keycard, private_key):
    """
    The bytes of the wrapped command that the card finds after a key
    template with no chain code and no byte following it.
    """
    template = b'\xA1\x22\x81\x20' + private_key
    command = copy.copy(keycard.session).wrap(
        constants.INS_LOAD_KEY, LoadKeyType.ECC, 0x00, template)
    return command[5 + len(template):]


def test_load_key_pair(verified_keycard):
    keycard = verified_keycard
    private_key = os.urandom(32)
    uid = sha256(public_key(private_key)).digest()

    assert keycard.load_key(LoadKeyType.ECC, private_key=private_key) == uid
    assert not derives(keycard)
    assert keycard.load_key(
        LoadKeyType.ECC, public_key=public_key(private_key),
        private_key=private_key) == uid
    assert not derives(keycard)
    assert keycard.load_key(
        LoadKeyType.EXTENDED_ECC, private_key=private_key,
        chain_code=CHAIN_CODE) == uid
    assert derives(keycard)


@pytest.mark.parametrize('left', [b'\x82', b'\x82\x20'], ids=[
    'chain-code-tag', 'chain-code-tag-and-length'])
def test_load_key_pair_whatever_the_command_leaves_behind(
    verified_keycard, left
):
    keycard = verified_keycard
    while True:
        private_key = os.urandom(32)
        if left_after_template(keycard, private_key).startswith(left):
            break

    uid = keycard.load_key(LoadKeyType.ECC, private_key=private_key)

    assert uid == sha256(public_key(private_key)).digest()
    assert not derives(keycard)
