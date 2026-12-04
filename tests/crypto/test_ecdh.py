import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PublicFormat,
)

from keycard.crypto.ecdh import (
    ecdh_shared_secret,
    generate_key_pair,
    uncompressed_public_key,
)


def public_key(scalar):
    return ec.derive_private_key(scalar, ec.SECP256K1()).public_key()


def test_generate_key_pair_returns_uncompressed_public_key():
    _, public_key = generate_key_pair()

    assert len(public_key) == 65
    assert public_key[0] == 0x04


def test_shared_secret_is_symmetric():
    key_a, public_a = generate_key_pair()
    key_b, public_b = generate_key_pair()

    secret = ecdh_shared_secret(key_a, public_b)

    assert len(secret) == 32
    assert secret == ecdh_shared_secret(key_b, public_a)


def test_shared_secret_rejects_invalid_point():
    key = ec.generate_private_key(ec.SECP256K1())

    with pytest.raises(ValueError):
        ecdh_shared_secret(key, b'\x04' + bytes(64))


@pytest.mark.parametrize('scalar', range(1, 9))
def test_uncompressed_public_key_accepts_every_encoding(scalar):
    key = public_key(scalar)
    uncompressed = key.public_bytes(
        Encoding.X962, PublicFormat.UncompressedPoint)
    compressed = key.public_bytes(
        Encoding.X962, PublicFormat.CompressedPoint)

    assert uncompressed_public_key(uncompressed) == uncompressed
    assert uncompressed_public_key(compressed) == uncompressed

    lifted = uncompressed_public_key(uncompressed[1:33])
    assert lifted[0] == 0x04
    assert lifted[1:33] == uncompressed[1:33]
    assert lifted[-1] % 2 == 0


def test_x_only_lift_gives_the_same_shared_secret():
    odd = next(s for s in range(1, 64) if public_key(s).public_bytes(
        Encoding.X962, PublicFormat.UncompressedPoint)[-1] % 2 == 1)
    peer = public_key(odd)
    uncompressed = peer.public_bytes(
        Encoding.X962, PublicFormat.UncompressedPoint)
    lifted = uncompressed_public_key(uncompressed[1:33])
    assert lifted != uncompressed

    key = ec.generate_private_key(ec.SECP256K1())
    assert ecdh_shared_secret(key, lifted) == ecdh_shared_secret(
        key, uncompressed)


@pytest.mark.parametrize('encoded', [
    b'',
    bytes(31),
    bytes(34),
    bytes(64),
    b'\x02' + b'\xff' * 32,
    b'\x04' + bytes(64),
])
def test_uncompressed_public_key_rejects_invalid_keys(encoded):
    with pytest.raises(ValueError):
        uncompressed_public_key(encoded)
