import pytest
from keycard._commands.load_key import load_key
from keycard import constants
from hashlib import sha256

# The key pair of the private key 1.
PRIVATE_KEY = (1).to_bytes(32, 'big')
PUBLIC_KEY = bytes.fromhex(
    '0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798'
    '483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8')
CHAIN_CODE = b'\x03' * 32
SEED = b'\xAA' * 64


def test_load_key_bip39(card):
    seed = b"\xAA" * 64
    fake_uid = b"\xBB" * 32
    card.send_secure_apdu.return_value = fake_uid

    result = load_key(
        card,
        key_type=constants.LoadKeyType.BIP39_SEED,
        bip39_seed=seed
    )

    card.send_secure_apdu.assert_called_once_with(
        ins=constants.INS_LOAD_KEY,
        p1=constants.LoadKeyType.BIP39_SEED,
        data=seed
    )
    assert result == fake_uid


def test_load_key_pair(card):
    public_key = PUBLIC_KEY
    private_key = PRIVATE_KEY
    uid = sha256(public_key).digest()
    card.send_secure_apdu.return_value = uid

    inner = b'\x80\x41' + public_key + b'\x81\x20' + private_key
    encoded = b'\xA1' + bytes([len(inner)]) + inner

    result = load_key(
        card,
        key_type=constants.LoadKeyType.ECC,
        public_key=public_key,
        private_key=private_key
    )

    card.send_secure_apdu.assert_called_once_with(
        ins=constants.INS_LOAD_KEY,
        p1=constants.LoadKeyType.ECC,
        data=encoded + b'\x00'
    )
    assert result == uid


def test_load_key_pair_without_chain_code_ends_with_a_byte_of_its_own(card):
    private_key = b'\x02' * 32

    load_key(
        card,
        key_type=constants.LoadKeyType.ECC,
        private_key=private_key
    )

    card.send_secure_apdu.assert_called_once_with(
        ins=constants.INS_LOAD_KEY,
        p1=constants.LoadKeyType.ECC,
        data=b'\xA1\x22\x81\x20' + private_key + b'\x00'
    )


def test_load_key_extended_long_form_length(card):
    public_key = PUBLIC_KEY
    private_key = PRIVATE_KEY
    chain_code = CHAIN_CODE
    card.send_secure_apdu.return_value = b'\xBB' * 32

    inner = (
        b'\x80\x41' + public_key +
        b'\x81\x20' + private_key +
        b'\x82\x20' + chain_code
    )
    encoded = b'\xA1\x81' + bytes([len(inner)]) + inner

    load_key(
        card,
        key_type=constants.LoadKeyType.EXTENDED_ECC,
        public_key=public_key,
        private_key=private_key,
        chain_code=chain_code
    )

    card.send_secure_apdu.assert_called_once_with(
        ins=constants.INS_LOAD_KEY,
        p1=constants.LoadKeyType.EXTENDED_ECC,
        data=encoded
    )


@pytest.mark.parametrize('length', [16, 64])
def test_load_key_lee_seed(card, length):
    seed = b"\xAA" * length
    card.send_secure_apdu.return_value = b"\xBB" * 32

    load_key(
        card,
        key_type=constants.LoadKeyType.LEE_SEED,
        bip39_seed=seed
    )

    card.send_secure_apdu.assert_called_once_with(
        ins=constants.INS_LOAD_KEY,
        p1=0x04,
        data=seed
    )


@pytest.mark.parametrize('key_type', [
    constants.LoadKeyType.BIP39_SEED,
    constants.LoadKeyType.LEE_SEED,
])
@pytest.mark.parametrize('length', [15, 65])
def test_seed_wrong_length(card, key_type, length):
    with pytest.raises(ValueError, match="Seed must be 16 to 64 bytes"):
        load_key(card, key_type=key_type, bip39_seed=b"\xAA" * length)
    card.send_secure_apdu.assert_not_called()


@pytest.mark.parametrize('key_type', [
    constants.LoadKeyType.BIP39_SEED,
    constants.LoadKeyType.LEE_SEED,
])
def test_seed_missing(card, key_type):
    with pytest.raises(ValueError, match="Seed must be 16 to 64 bytes"):
        load_key(card, key_type=key_type)


def test_ecc_missing_private_key(card):
    with pytest.raises(ValueError, match="Private key.*required"):
        load_key(
            card,
            key_type=constants.LoadKeyType.ECC,
            public_key=b"\x04" + b"\x01" * 64
        )


def test_extended_ecc_missing_private_key(card):
    with pytest.raises(ValueError, match="Private key.*required"):
        load_key(
            card,
            key_type=constants.LoadKeyType.EXTENDED_ECC,
            public_key=b"\x04" + b"\x02" * 64,
            chain_code=b"\x00" * 32
        )


@pytest.mark.parametrize('key_type,arguments,message', [
    (
        constants.LoadKeyType.ECC,
        {'private_key': PRIVATE_KEY, 'chain_code': CHAIN_CODE},
        'chain code',
    ),
    (
        constants.LoadKeyType.EXTENDED_ECC,
        {'private_key': PRIVATE_KEY},
        'chain code',
    ),
    (
        constants.LoadKeyType.ECC,
        {'private_key': PRIVATE_KEY, 'bip39_seed': SEED},
        'seed',
    ),
    (
        constants.LoadKeyType.EXTENDED_ECC,
        {
            'private_key': PRIVATE_KEY,
            'chain_code': CHAIN_CODE,
            'bip39_seed': SEED,
        },
        'seed',
    ),
    (
        constants.LoadKeyType.BIP39_SEED,
        {'bip39_seed': SEED, 'private_key': PRIVATE_KEY},
        'only a seed',
    ),
    (
        constants.LoadKeyType.BIP39_SEED,
        {'bip39_seed': SEED, 'public_key': PUBLIC_KEY},
        'only a seed',
    ),
    (
        constants.LoadKeyType.LEE_SEED,
        {'bip39_seed': SEED, 'chain_code': CHAIN_CODE},
        'only a seed',
    ),
], ids=[
    'ecc-chain-code', 'extended-no-chain-code', 'ecc-seed', 'extended-seed',
    'seed-private-key', 'seed-public-key', 'lee-seed-chain-code',
])
def test_arguments_that_do_not_fit_the_key_type(
    card, key_type, arguments, message
):
    with pytest.raises(ValueError, match=message):
        load_key(card, key_type=key_type, **arguments)
    card.send_secure_apdu.assert_not_called()


@pytest.mark.parametrize('arguments,message', [
    ({'private_key': PRIVATE_KEY[1:]}, 'Private key must be 32 bytes'),
    ({'private_key': PRIVATE_KEY + b'\x00'}, 'Private key must be 32 bytes'),
    (
        {'private_key': PRIVATE_KEY, 'chain_code': CHAIN_CODE[1:]},
        'Chain code must be 32 bytes',
    ),
    (
        {'private_key': PRIVATE_KEY, 'chain_code': CHAIN_CODE + b'\x00'},
        'Chain code must be 32 bytes',
    ),
], ids=['short-key', 'long-key', 'short-chain-code', 'long-chain-code'])
def test_key_of_wrong_length(card, arguments, message):
    key_type = (
        constants.LoadKeyType.EXTENDED_ECC if 'chain_code' in arguments
        else constants.LoadKeyType.ECC)

    with pytest.raises(ValueError, match=message):
        load_key(card, key_type=key_type, **arguments)
    card.send_secure_apdu.assert_not_called()


@pytest.mark.parametrize('public_key', [
    # The public key of the private key 2.
    bytes.fromhex(
        '04c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5'
        '1ae168fea63dc339a3c58419466ceaeef7f632653266d0e1236431a950cfe52a'),
    PUBLIC_KEY[:33],
    b'\x04' + b'\x01' * 64,
], ids=['other-key', 'compressed', 'off-curve'])
def test_public_key_of_another_private_key(card, public_key):
    with pytest.raises(ValueError, match='does not belong'):
        load_key(
            card,
            key_type=constants.LoadKeyType.ECC,
            public_key=public_key,
            private_key=PRIVATE_KEY,
        )
    card.send_secure_apdu.assert_not_called()


@pytest.mark.parametrize('private_key', [
    bytes(32),
    b'\xFF' * 32,
], ids=['zero', 'above-order'])
def test_public_key_with_a_private_key_off_the_curve_order(card, private_key):
    with pytest.raises(ValueError):
        load_key(
            card,
            key_type=constants.LoadKeyType.ECC,
            public_key=PUBLIC_KEY,
            private_key=private_key,
        )
    card.send_secure_apdu.assert_not_called()
