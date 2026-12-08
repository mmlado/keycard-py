import pytest

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import (
    Prehashed,
    encode_dss_signature,
)
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PublicFormat,
)

from keycard.commands.sign import sign
from keycard import constants
from keycard.exceptions import (
    InvalidResponseError,
    PINNotVerifiedError,
    UnsupportedByAppletError,
)
from keycard.parsing.keypath import KeyPath

from tests.fakes import (
    RECOVERY_NONCES,
    SIGNER,
    SIGNER_PUBLIC_KEY,
    ecdsa_signature,
)
from tests.states import card_state

SCHNORR = constants.SigningAlgorithm.SCHNORR_BIP340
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


def signature_template(*elements):
    inner = b''.join(elements)
    return b'\xA0\x81' + bytes([len(inner)]) + inner


def der_integer(value, length=None):
    length = length or value.bit_length() // 8 + 1
    return b'\x02' + bytes([length]) + value.to_bytes(length, 'big')


def raw_reply(digest, nonce=RECOVERY_NONCES[1][1]):
    r, s, recovery_id = ecdsa_signature(SIGNER, digest, nonce)
    raw = r.to_bytes(32, 'big') + s.to_bytes(32, 'big') + bytes([recovery_id])
    return b'\x80\x41' + raw


def assert_signed_by_signer(result, digest):
    assert result.public_key == SIGNER_PUBLIC_KEY
    SIGNER.get_verifying_key().verify_digest(result.signature, digest)


def sign_small(card, *fields):
    sequence = b''.join(fields)
    card.state = card_state(version=(4, 0))
    card.send_secure_apdu.return_value = signature_template(
        b'\x80\x41' + SMALL_PUBLIC_KEY,
        b'\x30' + bytes([len(sequence)]) + sequence)
    return sign(card, SMALL_DIGEST)


def test_sign_current_key(card):
    digest = b'\xAA' * 32
    card.send_secure_apdu.return_value = raw_reply(digest)
    card.state = card_state(version=(3, 2))

    result = sign(card, digest)

    card.send_secure_apdu.assert_called_once_with(
        ins=constants.INS_SIGN,
        p1=constants.DerivationOption.CURRENT,
        p2=constants.SigningAlgorithm.ECDSA_SECP256K1,
        data=digest,
    )
    assert_signed_by_signer(result, digest)


def test_sign_with_derivation_path(card):
    digest = bytes(32)
    card.send_secure_apdu.return_value = raw_reply(digest)
    key_path = KeyPath("m/44'/60'/0'/0/0")
    expected_data = digest + key_path.data

    result = sign(
        card,
        digest,
        p1=constants.DerivationOption.DERIVE,
        derivation_path=key_path.to_string()
    )

    card.send_secure_apdu.assert_called_once_with(
        ins=constants.INS_SIGN,
        p1=constants.DerivationOption.DERIVE,
        p2=constants.SigningAlgorithm.ECDSA_SECP256K1,
        data=expected_data,
    )
    assert_signed_by_signer(result, digest)


def test_sign_requires_pin(card):
    card.state = card_state(pin=False)
    digest = b'\xCC' * 32

    with pytest.raises(PINNotVerifiedError, match="PIN verification"):
        sign(card, digest)


def small_signature_reply():
    sequence = der_integer(SMALL_R) + der_integer(SMALL_S)
    return signature_template(
        b'\x80\x41' + SMALL_PUBLIC_KEY,
        b'\x30' + bytes([len(sequence)]) + sequence)


def test_sign_pinless_without_a_channel_is_sent_plain(card):
    card.state = card_state(channel=False, pin=False)
    card.send_apdu.return_value = small_signature_reply()

    result = sign(card, SMALL_DIGEST, constants.DerivationOption.PINLESS)

    card.send_apdu.assert_called_once_with(
        cla=constants.CLA_PROPRIETARY,
        ins=constants.INS_SIGN,
        p1=constants.DerivationOption.PINLESS,
        p2=constants.SigningAlgorithm.ECDSA_SECP256K1,
        data=SMALL_DIGEST)
    card.send_secure_apdu.assert_not_called()
    assert result.public_key == SMALL_PUBLIC_KEY


def test_sign_pinless_with_a_channel_open_goes_through_it(card):
    card.state = card_state(pin=False)
    card.send_secure_apdu.return_value = small_signature_reply()

    result = sign(card, SMALL_DIGEST, constants.DerivationOption.PINLESS)

    card.send_secure_apdu.assert_called_once_with(
        ins=constants.INS_SIGN,
        p1=constants.DerivationOption.PINLESS,
        p2=constants.SigningAlgorithm.ECDSA_SECP256K1,
        data=SMALL_DIGEST)
    card.send_apdu.assert_not_called()
    assert result.public_key == SMALL_PUBLIC_KEY


def test_sign_short_digest(card):
    short_digest = b'\xDD' * 10

    with pytest.raises(ValueError, match="Digest must be exactly 32 bytes"):
        sign(card, short_digest)


def test_sign_missing_path(card):
    digest = b'\xEE' * 32

    with pytest.raises(ValueError, match="Derivation path cannot be empty"):
        sign(
            card,
            digest,
            p1=constants.DerivationOption.DERIVE,
            derivation_path=None
        )


def test_sign_not_implemented_algo(card):
    digest = b'\xAB' * 32

    with pytest.raises(
        NotImplementedError,
        match="Signature algorithm 255 not supported"
    ):
        sign(card, digest, p2=0xFF)


def test_sign_raw_signature_wrong_length(card):
    digest = b'\xCC' * 32
    raw = b'\x01' * 64  # Should be 65 bytes
    encoded = b'\x80' + bytes([len(raw)]) + raw
    card.send_secure_apdu.return_value = encoded
    card.state = card_state(version=(3, 2), pin=True)
    with pytest.raises(ValueError, match="Expected 65-byte raw signature"):
        sign(card, digest)


def test_sign_current_key_on_v2_uses_master_key(card):
    digest = b'\xAA' * 32
    card.state = card_state(version=(4, 0))
    card.send_secure_apdu.return_value = raw_reply(digest)

    result = sign(card, digest)

    card.send_secure_apdu.assert_called_once_with(
        ins=constants.INS_SIGN,
        p1=constants.DerivationOption.DERIVE,
        p2=constants.SigningAlgorithm.ECDSA_SECP256K1,
        data=digest,
    )
    assert_signed_by_signer(result, digest)


def test_sign_master_path_sends_empty_path(card):
    digest = b'\xAA' * 32
    card.send_secure_apdu.return_value = raw_reply(digest)

    result = sign(
        card,
        digest,
        p1=constants.DerivationOption.DERIVE,
        derivation_path='m'
    )

    card.send_secure_apdu.assert_called_once_with(
        ins=constants.INS_SIGN,
        p1=constants.DerivationOption.DERIVE,
        p2=constants.SigningAlgorithm.ECDSA_SECP256K1,
        data=digest,
    )
    assert_signed_by_signer(result, digest)


@pytest.mark.parametrize('recovery_id, nonce', RECOVERY_NONCES)
def test_sign_raw_signature(card, recovery_id, nonce):
    digest = b'\x42' * 32
    reply = raw_reply(digest, nonce)
    card.send_secure_apdu.return_value = reply

    result = sign(card, digest)

    assert result.recovery_id == recovery_id
    assert result.signature == reply[2:66]
    assert_signed_by_signer(result, digest)


def test_sign_raw_signature_without_key(card):
    card.send_secure_apdu.return_value = b'\x80\x41' + bytes(65)

    with pytest.raises(ValueError, match="No public key"):
        sign(card, b'\x42' * 32)


def test_sign_ecdsa_v2_template(card):
    private_key = ec.generate_private_key(ec.SECP256K1())
    public_key = private_key.public_key().public_bytes(
        Encoding.X962, PublicFormat.UncompressedPoint)
    digest = b'\x42' * 32
    der = private_key.sign(digest, ec.ECDSA(Prehashed(hashes.SHA256())))
    card.state = card_state(version=(4, 0))
    card.send_secure_apdu.return_value = signature_template(
        b'\x80\x41' + public_key, der)

    result = sign(card, digest)

    assert result.public_key == public_key
    assert result.signature_der == der
    assert len(result.signature) == 64
    assert result.recovery_id in (0, 1)


def test_sign_ecdsa_short_fields(card):
    result = sign_small(card, der_integer(SMALL_R), der_integer(SMALL_S))

    assert result.public_key == SMALL_PUBLIC_KEY
    assert result.signature_der == encode_dss_signature(SMALL_R, SMALL_S)
    SMALL_KEY.verify(
        result.signature_der, SMALL_DIGEST,
        ec.ECDSA(Prehashed(hashes.SHA256())))


@pytest.mark.parametrize(
    'r_length, s_length', [(None, 32), (32, None), (33, 33)],
    ids=['s', 'r', 'both'])
def test_sign_ecdsa_fields_with_leading_zeros(card, r_length, s_length):
    shortest = sign_small(card, der_integer(SMALL_R), der_integer(SMALL_S))

    result = sign_small(
        card, der_integer(SMALL_R, r_length), der_integer(SMALL_S, s_length))

    assert result == shortest
    assert result.public_key == SMALL_PUBLIC_KEY
    SMALL_KEY.verify(
        result.signature_der, SMALL_DIGEST,
        ec.ECDSA(Prehashed(hashes.SHA256())))


@pytest.mark.parametrize('fields', [
    [der_integer(SMALL_R)],
    [der_integer(SMALL_R), der_integer(SMALL_S), b'\x00'],
    [der_integer(SMALL_R), der_integer(SMALL_S), der_integer(1)],
    [der_integer(SMALL_R), b'\x02\x01\x80'],
], ids=['one field', 'byte after', 'third field', 'negative'])
def test_sign_ecdsa_malformed_sequence(card, fields):
    with pytest.raises(ValueError):
        sign_small(card, *fields)


@pytest.mark.parametrize('tweak', [None, b'\x07' * 32])
def test_sign_schnorr_sends_tweak_before_path(card, tweak):
    card.state = card_state(version=(4, 0))
    digest = b'\xAA' * 32
    path = KeyPath("m/86'/0'/0'/0/0")
    signature = b'\x00' + b'\x22' * 31 + b'\x33' * 32
    card.send_secure_apdu.return_value = signature_template(
        b'\x80\x41' + PUBLIC_KEY, b'\x88\x40' + signature)

    result = sign(
        card,
        digest,
        p1=constants.DerivationOption.DERIVE,
        p2=SCHNORR,
        derivation_path=path.to_string(),
        tweak=tweak
    )

    card.send_secure_apdu.assert_called_once_with(
        ins=constants.INS_SIGN,
        p1=constants.DerivationOption.DERIVE,
        p2=SCHNORR,
        data=digest + (tweak or bytes(32)) + path.data,
    )
    assert result.algo == SCHNORR
    assert result.signature == signature
    assert result.public_key == PUBLIC_KEY
    assert result.recovery_id is None


def test_sign_schnorr_short_signature(card):
    card.state = card_state(version=(4, 0))
    card.send_secure_apdu.return_value = signature_template(
        b'\x80\x41' + PUBLIC_KEY, b'\x88\x3F' + bytes(63))

    with pytest.raises(ValueError, match="64-byte Schnorr signature"):
        sign(card, bytes(32), p1=constants.DerivationOption.DERIVE,
             p2=SCHNORR, derivation_path='m')


def test_sign_schnorr_tweak_wrong_length(card):
    with pytest.raises(ValueError, match="Tweak must be exactly 32 bytes"):
        sign(card, bytes(32), p2=SCHNORR, tweak=bytes(31))
    card.send_secure_apdu.assert_not_called()


def test_sign_ecdsa_rejects_tweak(card):
    with pytest.raises(ValueError, match="only used with Schnorr"):
        sign(card, bytes(32), tweak=bytes(32))
    card.send_secure_apdu.assert_not_called()


def test_sign_schnorr_needs_applet_4(card):
    card.state = card_state(version=(3, 2))

    with pytest.raises(UnsupportedByAppletError, match='applet 4.0'):
        sign(card, bytes(32), p1=constants.DerivationOption.DERIVE,
             p2=SCHNORR, derivation_path='m')

    card.send_secure_apdu.assert_not_called()


def test_sign_schnorr_rejects_ecdsa_answer(card):
    card.state = card_state(version=(4, 0))
    card.send_secure_apdu.return_value = signature_template(
        b'\x80\x41' + PUBLIC_KEY, b'\x30\x06\x02\x01\x01\x02\x01\x01')

    with pytest.raises(InvalidResponseError, match='Schnorr'):
        sign(card, bytes(32), p1=constants.DerivationOption.DERIVE,
             p2=SCHNORR, derivation_path='m')
