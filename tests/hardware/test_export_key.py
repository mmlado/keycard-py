import hmac
from hashlib import sha512

import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PublicFormat,
)
from ecdsa import SECP256k1

from keycard.constants import DerivationOption, LoadKeyType
from keycard.exceptions import APDUError
from keycard.secure_channel import SecureChannelVersion

pytestmark = [pytest.mark.card, pytest.mark.destructive]

SEED = bytes(range(64))
HARDENED = 0x80000000


def bip32_hardened_private(seed, *indexes):
    """The private key and chain code at a path of hardened indexes."""
    key = hmac.new(b'Bitcoin seed', seed, sha512).digest()
    for index in indexes:
        child = hmac.new(
            key[32:],
            b'\x00' + key[:32] + (HARDENED | index).to_bytes(4, 'big'),
            sha512
        ).digest()
        private_key = (
            int.from_bytes(child[:32], 'big') + int.from_bytes(key[:32], 'big')
        ) % SECP256k1.order
        key = private_key.to_bytes(32, 'big') + child[32:]
    return key[:32], key[32:]


def bip32_hardened(seed, *indexes):
    """The public key and chain code at a path of hardened indexes."""
    private_key, chain_code = bip32_hardened_private(seed, *indexes)
    public_key = ec.derive_private_key(
        int.from_bytes(private_key, 'big'), ec.SECP256K1()).public_key()
    return (
        public_key.public_bytes(Encoding.X962, PublicFormat.UncompressedPoint),
        chain_code,
    )


def test_export_key_from_the_current_key(verified_keycard):
    keycard = verified_keycard
    keycard.load_key(LoadKeyType.BIP39_SEED, bip39_seed=SEED)

    if keycard.secure_channel_version == SecureChannelVersion.V2:
        with pytest.raises(ValueError):
            keycard.export_key(DerivationOption.DERIVE, True, './0')
        return

    def public_key(path):
        return keycard.export_key(
            DerivationOption.DERIVE, True, path).public_key

    keycard.derive_key("m/1'")

    assert public_key('./0') == public_key("m/1'/0")
    assert public_key('./0') != public_key('m/0')

    keycard.derive_key('m')

    assert public_key('./0') == public_key('m/0')


def test_get_key_path_names_the_current_key(verified_keycard):
    keycard = verified_keycard
    if keycard.secure_channel_version == SecureChannelVersion.V2:
        pytest.skip('applet 3.x only')
    keycard.load_key(LoadKeyType.BIP39_SEED, bip39_seed=SEED)

    assert keycard.get_key_path == 'm'

    keycard.derive_key("m/44'/60'/0'/0/0")
    assert keycard.get_key_path == "m/44'/60'/0'/0/0"

    keycard.derive_key('../1')
    assert keycard.get_key_path == "m/44'/60'/0'/0/1"

    keycard.derive_key('m')
    assert keycard.get_key_path == 'm'


def test_export_extended_public_key(verified_keycard):
    keycard = verified_keycard
    keycard.load_key(LoadKeyType.BIP39_SEED, bip39_seed=SEED)

    exported = keycard.export_extended_public_key("m/44'/60'/0'")

    public_key, chain_code = bip32_hardened(SEED, 44, 60, 0)
    assert exported.public_key == public_key
    assert exported.chain_code == chain_code
    assert exported.private_key is None


def test_export_private_key_at_an_eip1581_path(verified_keycard):
    keycard = verified_keycard
    keycard.load_key(LoadKeyType.BIP39_SEED, bip39_seed=SEED)

    exported = keycard.export_key(
        DerivationOption.DERIVE, False, "m/43'/60'/1581'/0'/0'")

    private_key, _ = bip32_hardened_private(SEED, 43, 60, 1581, 0, 0)
    assert exported.private_key == private_key
    assert exported.public_key is None
    assert exported.chain_code is None


def test_export_private_key_outside_eip1581_is_refused(verified_keycard):
    keycard = verified_keycard
    keycard.load_key(LoadKeyType.BIP39_SEED, bip39_seed=SEED)
    path = "m/44'/60'/0'/0'/0'"

    with pytest.raises(APDUError) as error:
        keycard.export_key(DerivationOption.DERIVE, False, path)

    assert error.value.sw == 0x6985
    exported = keycard.export_key(DerivationOption.DERIVE, True, path)
    assert exported.public_key == bip32_hardened(SEED, 44, 60, 0, 0, 0)[0]
