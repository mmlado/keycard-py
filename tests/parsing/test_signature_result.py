import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import (
    Prehashed,
    decode_dss_signature,
    encode_dss_signature,
)
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PublicFormat,
)
from ecdsa import SECP256k1

from keycard.constants import SigningAlgorithm
from keycard.exceptions import InvalidResponseError
from keycard.parsing.signature_result import SignatureResult
from tests.fakes import (
    RECOVERY_NONCES,
    SIGNER,
    SIGNER_PUBLIC_KEY,
    der_integer,
    ecdsa_signature,
    raw_signature_reply,
    signature_template,
)

ECDSA = SigningAlgorithm.ECDSA_SECP256K1
SCHNORR = SigningAlgorithm.SCHNORR_BIP340
DIGEST = b'\x42' * 32
PUBLIC_KEY = b'\x04' + b'\x11' * 64

# A signature whose r and s are below 2^247, so each fits in 31 bytes.
SMALL_KEY = ec.derive_private_key(
    0xf2c5240e4480ddad56ee3892e5964cd18d49a9f16eadc46736d017f545e55152,
    ec.SECP256K1()).public_key()
SMALL_PUBLIC_KEY = SMALL_KEY.public_bytes(
    Encoding.X962, PublicFormat.UncompressedPoint)
SMALL_DIGEST = bytes.fromhex(
    'd9aa721ffd7c2ed23d631b6930447f2ea9f8380dcc513a2aac04d85aa049c1ac')
SMALL_R = 0x136933174bc388a74ebd6746e13afe0eef5d66580c8e23d33464c342dc0080
SMALL_S = 0x50671b78a14cc9f059e0e841a8b19e844b05b6ae587a0e96d022ec7da5f018


def ecdsa_template(public_key, *fields):
    sequence = b''.join(fields)
    return signature_template(
        b'\x80\x41' + public_key, b'\x30' + bytes([len(sequence)]) + sequence)


def signer_template(nonce, public_key=SIGNER_PUBLIC_KEY):
    r, s, _ = ecdsa_signature(SIGNER, DIGEST, nonce)
    return ecdsa_template(public_key, der_integer(r), der_integer(s))


def parse_small(*fields):
    return SignatureResult.parse(
        ecdsa_template(SMALL_PUBLIC_KEY, *fields), SMALL_DIGEST, ECDSA)


def raw(r, s, recovery_id):
    return b'\x80\x41' + r.to_bytes(32, 'big') + s.to_bytes(32, 'big') + bytes(
        [recovery_id])


def valid_r():
    return ecdsa_signature(SIGNER, DIGEST, RECOVERY_NONCES[0][1])[0]


def test_fields_are_taken_as_stored():
    result = SignatureResult(
        algo=ECDSA,
        r=(123).to_bytes(32, 'big'),
        s=(456).to_bytes(32, 'big'),
        public_key=PUBLIC_KEY,
        recovery_id=1)

    assert result.signature == result.r + result.s
    assert result.signature_der == bytes.fromhex('300702017b020201c8')
    assert decode_dss_signature(result.signature_der) == (123, 456)


@pytest.mark.parametrize('recovery_id, nonce', RECOVERY_NONCES)
def test_parse_raw_reply_recovers_the_public_key(recovery_id, nonce):
    reply = raw_signature_reply(DIGEST, nonce)

    result = SignatureResult.parse(reply, DIGEST, ECDSA)

    assert result.algo == ECDSA
    assert result.signature == reply[2:66]
    assert result.recovery_id == recovery_id
    assert result.public_key == SIGNER_PUBLIC_KEY
    SIGNER.get_verifying_key().verify_digest(result.signature, DIGEST)


@pytest.mark.parametrize('recovery_id, nonce', RECOVERY_NONCES)
def test_parse_template_finds_the_recovery_id(recovery_id, nonce):
    result = SignatureResult.parse(signer_template(nonce), DIGEST, ECDSA)

    assert result.recovery_id == recovery_id
    assert result.public_key == SIGNER_PUBLIC_KEY
    SIGNER.get_verifying_key().verify_digest(result.signature, DIGEST)


def test_parse_template_with_a_der_signature():
    private_key = ec.generate_private_key(ec.SECP256K1())
    public_key = private_key.public_key().public_bytes(
        Encoding.X962, PublicFormat.UncompressedPoint)
    der = private_key.sign(DIGEST, ec.ECDSA(Prehashed(hashes.SHA256())))

    result = SignatureResult.parse(
        signature_template(b'\x80\x41' + public_key, der), DIGEST, ECDSA)

    assert result.public_key == public_key
    assert result.signature_der == der
    assert result.recovery_id in (0, 1)


def test_parse_short_fields():
    result = parse_small(der_integer(SMALL_R), der_integer(SMALL_S))

    assert len(result.r) == len(result.s) == 32
    assert result.signature_der == encode_dss_signature(SMALL_R, SMALL_S)
    SMALL_KEY.verify(
        result.signature_der, SMALL_DIGEST,
        ec.ECDSA(Prehashed(hashes.SHA256())))


@pytest.mark.parametrize(
    'r_length, s_length', [(None, 32), (32, None), (33, 33)],
    ids=['s', 'r', 'both'])
def test_parse_fields_with_leading_zeros(r_length, s_length):
    shortest = parse_small(der_integer(SMALL_R), der_integer(SMALL_S))

    result = parse_small(
        der_integer(SMALL_R, r_length), der_integer(SMALL_S, s_length))

    assert result == shortest


def test_parse_schnorr_template():
    signature = b'\x00' + b'\x22' * 31 + b'\x33' * 32

    result = SignatureResult.parse(
        signature_template(b'\x80\x41' + PUBLIC_KEY, b'\x88\x40' + signature),
        DIGEST, SCHNORR)

    assert result.algo == SCHNORR
    assert result.signature == signature
    assert result.public_key == PUBLIC_KEY
    assert result.recovery_id is None


@pytest.mark.parametrize('reply, algo, match', [
    (b'\x81\x00', ECDSA, 'No template 0xA0 in reply'),
    (b'\xA0\x05\x80', ECDSA, 'Malformed TLV'),
    (b'\x80\x40' + bytes(64), ECDSA, 'Tag 0x80 in reply is 64 bytes, not 65'),
    (b'\x80\x41' + bytes(65), ECDSA, 'No public key for recovery ID 0'),
    (signature_template(b'\x80\x41' + PUBLIC_KEY), ECDSA,
     'No tag 0x30 in template 0xA0'),
    (signature_template(b'\x30\x06\x02\x01\x01\x02\x01\x01'), ECDSA,
     'No tag 0x80 in template 0xA0'),
    (signer_template(RECOVERY_NONCES[0][1], PUBLIC_KEY), ECDSA,
     'does not verify with the public key'),
    (signature_template(b'\x80\x41' + PUBLIC_KEY, b'\x88\x3F' + bytes(63)),
     SCHNORR, 'Tag 0x88 in template 0xA0 is 63 bytes, not 64'),
    (signature_template(b'\x88\x40' + bytes(64)), SCHNORR,
     'No tag 0x80 in template 0xA0'),
    (signature_template(
        b'\x80\x41' + PUBLIC_KEY, b'\x30\x06\x02\x01\x01\x02\x01\x01'),
     SCHNORR, 'Schnorr request without a Schnorr signature'),
    (signature_template(b'\x80\x41' + PUBLIC_KEY, b'\x88\x40' + bytes(64)),
     ECDSA, 'another algorithm with a Schnorr signature'),
], ids=[
    'no template', 'bad tlv', 'raw short', 'raw no key', 'no signature',
    'no public key', 'other public key', 'schnorr short',
    'schnorr no public key', 'ecdsa for schnorr', 'schnorr for ecdsa',
])
def test_parse_refuses_a_malformed_reply(reply, algo, match):
    with pytest.raises(InvalidResponseError, match=match):
        SignatureResult.parse(reply, DIGEST, algo)


def test_parse_refuses_a_raw_reply_to_a_schnorr_request():
    with pytest.raises(InvalidResponseError, match='Schnorr request'):
        SignatureResult.parse(raw_signature_reply(DIGEST), DIGEST, SCHNORR)


@pytest.mark.parametrize('recovery_id', [0, 1])
def test_parse_refuses_a_signature_with_the_point_at_infinity(recovery_id):
    # R = 2G and s = e / 2 make the candidate key for even y the infinity.
    digest = bytes(range(32))
    order = SECP256k1.order
    r = (2 * SECP256k1.generator).x() % order
    s = int.from_bytes(digest, 'big') * pow(2, -1, order) % order

    with pytest.raises(InvalidResponseError, match='No public key'):
        SignatureResult.parse(raw(r, s, recovery_id), digest, ECDSA)


def test_parse_refuses_a_recovery_id_without_a_key():
    r, s, _ = ecdsa_signature(SIGNER, DIGEST, RECOVERY_NONCES[0][1])

    with pytest.raises(InvalidResponseError, match='recovery ID 2'):
        SignatureResult.parse(raw(r, s, 2), DIGEST, ECDSA)


@pytest.mark.parametrize('r, s', [
    (5, 1),
    (0, 1),
    (SECP256k1.order, 1),
    (valid_r(), 0),
])
def test_parse_refuses_a_raw_signature_that_gives_no_key(r, s):
    with pytest.raises(InvalidResponseError, match='recovery ID 0'):
        SignatureResult.parse(raw(r, s, 0), DIGEST, ECDSA)


@pytest.mark.parametrize('fields', [
    [der_integer(SMALL_R)],
    [der_integer(SMALL_R), der_integer(SMALL_S), b'\x00'],
    [der_integer(SMALL_R), der_integer(SMALL_S), der_integer(1)],
    [der_integer(SMALL_R), b'\x02\x01\x80'],
    [der_integer(SMALL_R), der_integer(2 ** 256 + 1)],
], ids=['one field', 'byte after', 'third field', 'negative', 'too long'])
def test_parse_refuses_a_malformed_ecdsa_sequence(fields):
    with pytest.raises(InvalidResponseError, match='ECDSA signature'):
        parse_small(*fields)
