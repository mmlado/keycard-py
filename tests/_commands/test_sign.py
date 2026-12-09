import pytest

from keycard._commands.sign import sign
from keycard import constants
from keycard.exceptions import (
    InvalidResponseError,
    PINNotVerifiedError,
    UnsupportedByAppletError,
)
from keycard.parsing.keypath import KeyPath

from tests.fakes import (
    SIGNER,
    SIGNER_PUBLIC_KEY,
    raw_signature_reply,
    signature_template,
)
from tests.states import card_state

SCHNORR = constants.SigningAlgorithm.SCHNORR_BIP340
PUBLIC_KEY = b'\x04' + b'\x11' * 64
DIGEST = b'\x42' * 32


def assert_signed_by_signer(result, digest):
    assert result.public_key == SIGNER_PUBLIC_KEY
    SIGNER.get_verifying_key().verify_digest(result.signature, digest)


def test_sign_current_key(card):
    digest = b'\xAA' * 32
    card.send_secure_apdu.return_value = raw_signature_reply(digest)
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
    card.send_secure_apdu.return_value = raw_signature_reply(digest)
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


def test_sign_pinless_without_a_channel_is_sent_plain(card):
    card.state = card_state(channel=False, pin=False)
    card.send_apdu.return_value = raw_signature_reply(DIGEST)

    result = sign(card, DIGEST, constants.DerivationOption.PINLESS)

    card.send_apdu.assert_called_once_with(
        cla=constants.CLA_PROPRIETARY,
        ins=constants.INS_SIGN,
        p1=constants.DerivationOption.PINLESS,
        p2=constants.SigningAlgorithm.ECDSA_SECP256K1,
        data=DIGEST)
    card.send_secure_apdu.assert_not_called()
    assert_signed_by_signer(result, DIGEST)


def test_sign_pinless_with_a_channel_open_goes_through_it(card):
    card.state = card_state(pin=False)
    card.send_secure_apdu.return_value = raw_signature_reply(DIGEST)

    result = sign(card, DIGEST, constants.DerivationOption.PINLESS)

    card.send_secure_apdu.assert_called_once_with(
        ins=constants.INS_SIGN,
        p1=constants.DerivationOption.PINLESS,
        p2=constants.SigningAlgorithm.ECDSA_SECP256K1,
        data=DIGEST)
    card.send_apdu.assert_not_called()
    assert_signed_by_signer(result, DIGEST)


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


def test_sign_current_key_on_v2_uses_master_key(card):
    digest = b'\xAA' * 32
    card.state = card_state(version=(4, 0))
    card.send_secure_apdu.return_value = raw_signature_reply(digest)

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
    card.send_secure_apdu.return_value = raw_signature_reply(digest)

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


def test_sign_refuses_a_malformed_reply(card):
    card.send_secure_apdu.return_value = b'\x80\x41' + bytes(65)

    with pytest.raises(InvalidResponseError, match='No public key'):
        sign(card, DIGEST)
