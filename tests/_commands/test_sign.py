import pytest

from keycard._commands import sign
from keycard.constants import DerivationOption, SigningAlgorithm
from keycard.exceptions import UnsupportedByAppletError
from keycard.parsing.keypath import KeyPath
from keycard.secure_channel import SecureChannelVersion

V1 = SecureChannelVersion.V1
V2 = SecureChannelVersion.V2
ECDSA = SigningAlgorithm.ECDSA_SECP256K1
SCHNORR = SigningAlgorithm.SCHNORR_BIP340
DIGEST = b'\x42' * 32


def test_sign_current_key():
    assert sign.request(DIGEST, DerivationOption.CURRENT, None, None, V1) == (
        DerivationOption.CURRENT, DIGEST)


@pytest.mark.parametrize('option', [
    DerivationOption.DERIVE, DerivationOption.DERIVE_AND_MAKE_CURRENT])
@pytest.mark.parametrize('path', ["m/44'/60'/0'/0/0", '../0', './0'])
def test_sign_with_derivation_path(option, path):
    key_path = KeyPath(path)

    assert sign.request(DIGEST, option, path, None, V1) == (
        option | key_path.source, DIGEST + key_path.data)


@pytest.mark.parametrize('path', ['../0', './0', '0'])
def test_sign_on_v2_starts_at_master(path):
    with pytest.raises(ValueError, match=f'^Path {path!r} must start at m$'):
        sign.request(DIGEST, DerivationOption.DERIVE, path, None, V2)


def test_sign_on_v2_from_master():
    assert sign.request(DIGEST, DerivationOption.DERIVE, 'm/0', None, V2) == (
        DerivationOption.DERIVE, DIGEST + bytes(4))


def test_sign_pinless_sends_the_digest():
    assert sign.request(DIGEST, DerivationOption.PINLESS, None, None, V1) == (
        DerivationOption.PINLESS, DIGEST)


@pytest.mark.parametrize('length', [10, 31, 33])
def test_sign_short_digest(length):
    with pytest.raises(ValueError, match="Digest must be exactly 32 bytes"):
        sign.arguments(bytes(length), ECDSA, None, V1)


def test_sign_empty_path():
    with pytest.raises(ValueError, match="^Empty path$"):
        sign.request(DIGEST, DerivationOption.DERIVE, '', None, V1)


def test_sign_missing_path():
    with pytest.raises(TypeError, match="Path must be a string"):
        sign.request(DIGEST, DerivationOption.DERIVE, None, None, V1)


def test_sign_not_implemented_algo():
    with pytest.raises(
        NotImplementedError,
        match="Signature algorithm 255 not supported"
    ):
        sign.arguments(DIGEST, 0xFF, None, V2)


def test_sign_current_key_on_v2_uses_master_key():
    assert sign.request(DIGEST, DerivationOption.CURRENT, None, None, V2) == (
        DerivationOption.DERIVE, DIGEST)


def test_sign_master_path_sends_empty_path():
    assert sign.request(DIGEST, DerivationOption.DERIVE, 'm', None, V1) == (
        DerivationOption.DERIVE, DIGEST)


def test_sign_ecdsa_has_no_tweak():
    assert sign.arguments(DIGEST, ECDSA, None, V2) is None


@pytest.mark.parametrize('tweak,sent', [
    (None, bytes(32)),
    (b'\x07' * 32, b'\x07' * 32),
])
def test_sign_schnorr_sends_tweak_before_path(tweak, sent):
    path = KeyPath("m/86'/0'/0'/0/0")

    assert sign.arguments(DIGEST, SCHNORR, tweak, V2) == sent
    assert sign.request(
        DIGEST, DerivationOption.DERIVE, path.to_string(), sent, V2
    ) == (DerivationOption.DERIVE, DIGEST + sent + path.data)


@pytest.mark.parametrize('length', [0, 31, 33])
def test_sign_schnorr_tweak_wrong_length(length):
    with pytest.raises(ValueError, match="Tweak must be exactly 32 bytes"):
        sign.arguments(DIGEST, SCHNORR, bytes(length), V2)


def test_sign_ecdsa_rejects_tweak():
    with pytest.raises(ValueError, match="only used with Schnorr"):
        sign.arguments(DIGEST, ECDSA, bytes(32), V2)


def test_sign_schnorr_needs_applet_4():
    with pytest.raises(UnsupportedByAppletError, match='applet 4.0'):
        sign.arguments(DIGEST, SCHNORR, None, V1)


def test_sign_schnorr_checks_the_tweak_before_the_applet():
    with pytest.raises(ValueError, match="Tweak must be exactly 32 bytes"):
        sign.arguments(DIGEST, SCHNORR, bytes(31), V1)
