import contextlib

import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PublicFormat,
)

from keycard import constants
from keycard.apdu import APDUResponse
from keycard.constants import DerivationOption, LoadKeyType
from keycard.exceptions import (
    APDUError,
    InvalidResponseError,
    InvalidStateError,
    NotInitializedError,
    PINBlockedError,
    PINNotVerifiedError,
    PUKBlockedError,
    SecureChannelNotOpenError,
    UnsupportedByAppletError,
    UntrustedCardError,
    WrongPUKError,
)
from keycard.keycard import KeyCard
from keycard.parsing.keypath import KeyPath
from keycard.parsing.lee_keys import LeeKeys
from keycard.secure_channel import SecureChannelV2, SecureChannelVersion

from tests.fakes import FailingOnce, signature_template, tlv
from tests.identity_helpers import make_card_identity
from tests.states import application_info
from tests.v4_card import MASTER_PUBLIC_KEY, V4Card

PIN = '123456'
PUK = '123456789012'


def keycard_for(card, **kwargs):
    kwargs.setdefault('ca_public_keys', [constants.TEST_CA_PUBLIC_KEY])
    keycard = KeyCard(card, **kwargs)
    keycard.select()
    return keycard


def test_select_reports_v2():
    keycard = keycard_for(V4Card())

    assert keycard.is_selected
    assert keycard.secure_channel_version == SecureChannelVersion.V2
    assert keycard.card_public_key is None
    assert not keycard.is_initialized


@pytest.mark.parametrize('lee_mode', [True, False])
def test_select_reports_lee_mode(lee_mode):
    card = V4Card()
    keycard = keycard_for(card)
    keycard.init(PIN, PUK)
    card.lee_mode = lee_mode

    keycard.select()

    assert keycard.is_lee_mode is lee_mode


SEED = bytes(range(32))
LOAD_KEY_ARGS = {
    LoadKeyType.LEE_SEED: {'bip39_seed': SEED},
    LoadKeyType.BIP39_SEED: {'bip39_seed': SEED},
    LoadKeyType.ECC: {'private_key': bytes(31) + b'\x01'},
}


def keycard_in_lee_mode(card, lee_mode, transport=None):
    for ins in (constants.INS_LOAD_KEY, constants.INS_GENERATE_KEY,
                constants.INS_REMOVE_KEY):
        card.replies[ins] = (b'', 0x9000)
    keycard = keycard_for(transport or card)
    keycard.init(PIN, PUK)
    keycard.verify_pin(PIN)
    if lee_mode:
        keycard.load_key(LoadKeyType.LEE_SEED, bip39_seed=SEED)
    assert keycard.is_lee_mode is lee_mode
    return keycard


@pytest.mark.parametrize('key_type,lee_mode', [
    (LoadKeyType.LEE_SEED, True),
    (LoadKeyType.BIP39_SEED, False),
    (LoadKeyType.ECC, False),
])
def test_load_key_sets_lee_mode(key_type, lee_mode):
    keycard = keycard_in_lee_mode(V4Card(), not lee_mode)

    keycard.load_key(key_type, **LOAD_KEY_ARGS[key_type])

    assert keycard.is_lee_mode is lee_mode


@pytest.mark.parametrize('lee_mode', [True, False])
def test_refused_load_key_keeps_lee_mode(lee_mode):
    card = V4Card()
    keycard = keycard_in_lee_mode(card, lee_mode)
    key_type = LoadKeyType.ECC if lee_mode else LoadKeyType.LEE_SEED
    card.replies[constants.INS_LOAD_KEY] = (b'', 0x6A80)

    with pytest.raises(APDUError):
        keycard.load_key(key_type, **LOAD_KEY_ARGS[key_type])

    assert keycard.is_lee_mode is lee_mode


@pytest.mark.parametrize('method', [
    'generate_key', 'remove_key', 'factory_reset'])
def test_key_change_leaves_lee_mode(method):
    keycard = keycard_in_lee_mode(V4Card(), True)

    getattr(keycard, method)()

    assert not keycard.is_lee_mode


@pytest.mark.parametrize('method,ins', [
    ('generate_key', constants.INS_GENERATE_KEY),
    ('remove_key', constants.INS_REMOVE_KEY),
])
def test_refused_key_change_keeps_lee_mode(method, ins):
    card = V4Card()
    keycard = keycard_in_lee_mode(card, True)
    card.replies[ins] = (b'', 0x6985)

    with pytest.raises(APDUError):
        getattr(keycard, method)()

    assert keycard.is_lee_mode


def test_failed_factory_reset_keeps_lee_mode():
    card = V4Card()
    transport = FailingOnce(card)
    keycard = keycard_in_lee_mode(card, True, transport)
    transport.error = ConnectionError('reader gone')

    with pytest.raises(ConnectionError):
        keycard.factory_reset()

    assert keycard.is_lee_mode


def test_open_secure_channel():
    keycard = keycard_for(V4Card())

    keycard.open_secure_channel()

    assert isinstance(keycard.session, SecureChannelV2)
    assert keycard.is_secure_channel_open


def test_init_opens_channel_and_initializes():
    card = V4Card()
    keycard = keycard_for(card)

    keycard.init(PIN, PUK)

    assert card.inner_apdus == [
        bytes([0x80, 0xFE, 0x00, 0x00, 18]) + PIN.encode() + PUK.encode()]
    assert keycard.is_secure_channel_open
    assert keycard.is_initialized


def test_init_with_retries_and_alt_pin():
    card = V4Card()
    keycard = keycard_for(card)

    keycard.init(PIN, PUK, pin_retries=5, puk_retries=10, alt_pin='654321')

    assert card.inner_apdus[0][5:] == (
        PIN.encode() + PUK.encode() + b'\x05\x0a' + b'654321')


def test_commands_after_init_use_the_channel():
    card = V4Card()
    keycard = keycard_for(card)
    keycard.init(PIN, PUK)

    assert keycard.verify_pin(PIN) is True
    assert keycard.verify_pin('000000') is False
    assert keycard.status.pin_retry_count == 2
    assert card.counter == 4


def test_tries_left_after_a_wrong_pin_and_a_wrong_puk():
    card = V4Card()
    keycard = keycard_for(card)
    keycard.init(PIN, PUK)
    assert keycard.pin_tries_left is None

    assert keycard.verify_pin('000000') is False
    assert keycard.pin_tries_left == 2
    assert keycard.verify_pin(PIN) is True
    assert keycard.pin_tries_left is None

    card.pin_tries = 0
    with pytest.raises(APDUError):
        keycard.unblock_pin('000000000000', '654321')
    assert keycard.puk_tries_left == 4
    keycard.unblock_pin(PUK, '654321')
    assert keycard.puk_tries_left is None


def test_last_wrong_pin_raises_pin_blocked_with_no_tries_left():
    card = V4Card()
    keycard = keycard_for(card)
    keycard.init(PIN, PUK)
    card.pin_tries = 1

    with pytest.raises(PINBlockedError):
        keycard.verify_pin('000000')

    assert keycard.pin_tries_left == 0
    assert not keycard.is_pin_verified


def test_verify_pin_failing_otherwise_keeps_the_tries_left():
    transport = FailingOnce(V4Card())
    keycard = keycard_for(transport)
    keycard.init(PIN, PUK)
    keycard.verify_pin('000000')
    transport.error = ConnectionError('reader gone')

    with pytest.raises(ConnectionError):
        keycard.verify_pin(PIN)
    with pytest.raises(SecureChannelNotOpenError):
        keycard.verify_pin(PIN)

    assert keycard.pin_tries_left == 2
    assert not keycard.is_pin_verified


@pytest.mark.parametrize('sw,error,tries_left', [
    (0x63C2, WrongPUKError, 2),
    (0x63C0, PUKBlockedError, 0),
], ids=['wrong_puk', 'blocked'])
def test_wrong_puk_raises_with_the_tries_left(sw, error, tries_left):
    card = V4Card()
    keycard = keycard_for(card)
    keycard.init(PIN, PUK)
    keycard.verify_pin('000000')
    card.pin_tries = 0
    card.wrong_puk_sw = sw

    with pytest.raises(error) as excinfo:
        keycard.unblock_pin('000000000000', '654321')

    assert excinfo.value.tries_left == tries_left
    assert (keycard.pin_tries_left, keycard.puk_tries_left) == (2, tries_left)


def test_unblock_pin_forgets_both_tries_left():
    card = V4Card()
    keycard = keycard_for(card)
    keycard.init(PIN, PUK)
    keycard.verify_pin('000000')
    card.pin_tries = 0
    with pytest.raises(WrongPUKError):
        keycard.unblock_pin('000000000000', '654321')

    keycard.unblock_pin(PUK, '654321')

    assert (keycard.pin_tries_left, keycard.puk_tries_left) == (None, None)
    assert keycard.is_pin_verified


def test_unblock_pin_refused_while_not_blocked_keeps_the_tries_left():
    card = V4Card()
    keycard = keycard_for(card)
    keycard.init(PIN, PUK)
    keycard.verify_pin('000000')
    card.pin_tries = 0
    with pytest.raises(WrongPUKError):
        keycard.unblock_pin('000000000000', '654321')
    card.pin_tries = 2

    with pytest.raises(APDUError):
        keycard.unblock_pin(PUK, '654321')

    assert (keycard.pin_tries_left, keycard.puk_tries_left) == (2, 4)


def test_card_error_comes_back_as_apdu_error():
    card = V4Card()
    keycard = keycard_for(card)
    keycard.open_secure_channel()

    with pytest.raises(APDUError) as excinfo:
        keycard.send_secure_apdu(ins=0x99)

    assert excinfo.value.sw == 0x6D00
    assert keycard.is_secure_channel_open


class TamperingOnce(FailingOnce):
    """Flips a bit of the next command's tag."""

    tamper = False

    def send_apdu(self, apdu: bytes) -> APDUResponse:
        if self.tamper:
            self.tamper = False
            apdu = apdu[:-1] + bytes([apdu[-1] ^ 1])
        return super().send_apdu(apdu)


def test_a_command_with_a_bad_tag_closes_the_channel_on_both_sides():
    card = V4Card()
    transport = TamperingOnce(card)
    keycard = keycard_for(transport)
    keycard.init(PIN, PUK)
    assert keycard.verify_pin(PIN)
    session = keycard.session
    transport.tamper = True

    with pytest.raises(APDUError) as excinfo:
        keycard.status

    assert type(excinfo.value) is APDUError
    assert excinfo.value.sw == 0x6982
    assert not session.is_open
    assert card.channel is None
    assert not keycard.is_secure_channel_open
    assert not keycard.state.is_secure_channel_lost
    assert keycard.is_pin_verified
    with pytest.raises(APDUError) as excinfo:
        keycard.get_data()
    assert excinfo.value.sw == 0x6985
    assert transport.apdus[-1][:2] == bytes([0x80, constants.INS_GET_DATA])
    keycard.open_secure_channel()
    assert keycard.status.pin_retry_count == 3


@pytest.mark.parametrize('call', [
    lambda kc: kc.verify_pin(PIN),
    lambda kc: kc.unblock_pin(PUK, PIN),
], ids=['verify_pin', 'unblock_pin'])
def test_a_pin_command_with_a_bad_tag_keeps_the_pin_verified(call):
    transport = TamperingOnce(V4Card())
    keycard = keycard_for(transport)
    keycard.init(PIN, PUK)
    assert keycard.verify_pin(PIN)
    transport.tamper = True

    with pytest.raises(APDUError) as excinfo:
        call(keycard)

    assert type(excinfo.value) is APDUError
    assert excinfo.value.sw == 0x6982
    assert not keycard.is_secure_channel_open
    assert not keycard.state.is_secure_channel_lost
    assert keycard.is_pin_verified


def test_open_secure_channel_after_transport_error():
    transport = FailingOnce(V4Card())
    keycard = keycard_for(transport)
    keycard.init(PIN, PUK)
    transport.error = ConnectionError('reader gone')
    with pytest.raises(ConnectionError):
        keycard.status

    keycard.open_secure_channel()

    assert keycard.status.pin_retry_count == 3


def test_select_closes_the_channel():
    keycard = keycard_for(V4Card())
    keycard.open_secure_channel()

    keycard.select()

    assert not keycard.is_secure_channel_open


def test_untrusted_ca_is_rejected_before_handshake():
    card = V4Card()
    keycard = keycard_for(
        card, ca_public_keys=[constants.OFFICIAL_CA_PUBLIC_KEY])

    with pytest.raises(UntrustedCardError):
        keycard.open_secure_channel()

    assert card.channel is None
    assert not keycard.state.is_secure_channel_lost


def test_default_trust_is_official_ca_only():
    card = V4Card()
    keycard = KeyCard(card)
    keycard.select()

    assert keycard.ca_public_keys == [constants.OFFICIAL_CA_PUBLIC_KEY]
    with pytest.raises(UntrustedCardError):
        keycard.open_secure_channel()


def test_trusted_identity_key_without_trusted_ca():
    card = V4Card(identity=make_card_identity(ca_private_key=12345))
    identity_key = card.identity.certificate[:33]
    keycard = keycard_for(
        card,
        ca_public_keys=[constants.OFFICIAL_CA_PUBLIC_KEY],
        trusted_identity_keys=[identity_key],
    )

    keycard.open_secure_channel()

    assert keycard.is_secure_channel_open


def test_bad_handshake_signature_is_rejected():
    card = V4Card()
    card.sign_transcript = False
    keycard = keycard_for(card)

    with pytest.raises(InvalidResponseError, match='signature is invalid'):
        keycard.open_secure_channel()

    assert not keycard.is_secure_channel_open
    assert keycard.state.is_secure_channel_lost


def test_failed_handshake_ends_the_session_that_was_open():
    card = V4Card()
    keycard = keycard_for(card)
    keycard.open_secure_channel()
    card.sign_transcript = False

    with pytest.raises(InvalidResponseError, match='signature is invalid'):
        keycard.open_secure_channel()

    assert keycard.session is None
    assert not keycard.is_secure_channel_open
    assert keycard.state.is_secure_channel_lost


LOST = (
    '^Secure channel lost: select the applet or open the secure channel '
    'again first$')


class TamperingReplyOnce(FailingOnce):
    """Flips a bit of the next response's data."""

    tamper = False

    def send_apdu(self, apdu: bytes) -> APDUResponse:
        response = super().send_apdu(apdu)
        if not self.tamper:
            return response
        self.tamper = False
        return APDUResponse(
            bytes([response.data[0] ^ 1]) + response.data[1:],
            response.status_word)


@pytest.mark.parametrize('how', ['transport', 'tampered', 'handshake'])
def test_get_data_refuses_a_lost_channel_without_sending(how):
    card = V4Card()
    card.data[constants.StorageSlot.PUBLIC] = b'data'
    transport = TamperingReplyOnce(card)
    keycard = keycard_for(transport)
    keycard.init(PIN, PUK)
    if how == 'transport':
        transport.error = ConnectionError('reader gone')
        with pytest.raises(ConnectionError):
            keycard.status
    elif how == 'tampered':
        transport.tamper = True
        with pytest.raises(InvalidResponseError):
            keycard.status
    else:
        card.sign_transcript = False
        with pytest.raises(InvalidResponseError):
            keycard.open_secure_channel()
        card.sign_transcript = True
    sent = transport.sent

    with pytest.raises(InvalidStateError, match=LOST):
        keycard.get_data()

    assert transport.sent == sent
    keycard.open_secure_channel()
    assert keycard.get_data() == b'data'


def test_pairing_secret_rejected_on_v2():
    keycard = keycard_for(V4Card())

    with pytest.raises(ValueError, match='pairing secret'):
        keycard.init(PIN, PUK, 'KeycardTest')


def test_export_current_key_is_the_master_key_on_v2():
    card = V4Card()
    keycard = keycard_for(card)
    keycard.init(PIN, PUK)
    keycard.verify_pin(PIN)

    key = keycard.export_current_key(public_only=True)

    assert card.inner_apdus[-1] == bytes([0x80, 0xC2, 0x00, 0x01, 0x00])
    assert key.public_key == MASTER_PUBLIC_KEY


def test_v1_open_requires_pairing():
    keycard = KeyCard(V4Card())
    keycard.state.selected(application_info((3, 2)))

    with pytest.raises(InvalidStateError, match='needs a pairing'):
        keycard.open_secure_channel()


def test_v1_init_requires_pairing_secret():
    keycard = KeyCard(V4Card())
    keycard.state.selected(application_info((3, 2), initialized=False))

    with pytest.raises(ValueError, match='need a pairing secret'):
        keycard.init(PIN, PUK)


@pytest.mark.parametrize('command', [
    lambda keycard: keycard.verify_pin(PIN),
    lambda keycard: keycard.change_pin('654321'),
    lambda keycard: keycard.unblock_pin(PUK, '654321'),
    lambda keycard: keycard.generate_key(),
    lambda keycard: keycard.load_key(
        LoadKeyType.BIP39_SEED, bip39_seed=bytes(64)),
    lambda keycard: keycard.sign(bytes(32)),
    lambda keycard: keycard.export_key(DerivationOption.DERIVE, True, 'm'),
    lambda keycard: keycard.ecdh(b'\x04' + bytes(64), "m/44'/1237'/0'/0/0"),
    lambda keycard: keycard.store_data(b'data'),
    lambda keycard: keycard.get_data(),
    lambda keycard: keycard.status,
], ids=[
    'verify_pin', 'change_pin', 'unblock_pin', 'generate_key', 'load_key',
    'sign', 'export_key', 'ecdh', 'store_data', 'get_data', 'status',
])
def test_card_before_init_refuses_secured_commands(command):
    card = V4Card()
    keycard = keycard_for(card)
    keycard.open_secure_channel()
    # The applet answers VERIFY PIN with a success before INIT.
    keycard.state.pin_verified()

    with pytest.raises(NotInitializedError, match='Card Initialization'):
        command(keycard)

    assert card.inner_apdus == []


@pytest.mark.parametrize('command', [
    lambda keycard: keycard.change_pin('654321'),
    lambda keycard: keycard.change_puk(PUK),
    lambda keycard: keycard.remove_key(),
    lambda keycard: keycard.export_lee(),
    lambda keycard: keycard.export_bip85("m/83696968'/0'/0'", 32),
    lambda keycard: keycard.ecdh(b'\x04' + bytes(64), "m/44'/1237'/0'/0/0"),
    lambda keycard: keycard.load_key(
        LoadKeyType.BIP39_SEED, bip39_seed=bytes(64)),
    lambda keycard: keycard.export_key(DerivationOption.DERIVE, True, 'm'),
    lambda keycard: keycard.export_current_key(public_only=True),
    lambda keycard: keycard.export_extended_public_key("m/44'"),
    lambda keycard: keycard.sign(bytes(32)),
    lambda keycard: keycard.sign_with_path(bytes(32), "m/44'/60'/0'/0/0"),
    lambda keycard: keycard.store_data(b'data'),
], ids=[
    'change_pin', 'change_puk', 'remove_key', 'export_lee', 'export_bip85',
    'ecdh', 'load_key', 'export_key', 'export_current_key',
    'export_extended_public_key', 'sign', 'sign_with_path', 'store_data',
])
def test_card_before_init_refuses_before_the_pin(command):
    card = V4Card()
    keycard = keycard_for(card)
    keycard.open_secure_channel()

    with pytest.raises(NotInitializedError, match='Card Initialization'):
        command(keycard)

    assert card.inner_apdus == []


def test_card_before_init_takes_init():
    card = V4Card()
    keycard = keycard_for(card)
    keycard.open_secure_channel()

    keycard.init(PIN, PUK)

    assert keycard.verify_pin(PIN)


def test_card_before_init_takes_factory_reset():
    card = V4Card()
    keycard = keycard_for(card)
    keycard.open_secure_channel()

    keycard.factory_reset()

    assert card.channel is None
    assert not keycard.is_secure_channel_open


def test_get_challenge_before_init():
    card = V4Card()
    keycard = keycard_for(card)
    keycard.open_secure_channel()

    assert keycard.get_challenge(16) == bytes(16)
    assert card.inner_apdus[-1] == bytes([0x80, 0x84, 16, 0x00, 0])
    assert not keycard.is_initialized


@pytest.mark.parametrize('length', [1, 32, 245])
def test_get_challenge_goes_through_the_channel(length):
    transport = FailingOnce(V4Card())
    keycard = keycard_for(transport)
    keycard.init(PIN, PUK)
    sent = transport.sent

    assert keycard.get_challenge(length) == bytes(length)

    assert transport.card.inner_apdus[-1] == bytes(
        [0x80, 0x84, length, 0x00, 0])
    assert transport.sent == sent + 1


def test_get_challenge_without_a_channel_raises_without_sending():
    transport = FailingOnce(V4Card())
    keycard = keycard_for(transport)
    keycard.init(PIN, PUK)
    keycard.select()
    sent = transport.sent

    with pytest.raises(SecureChannelNotOpenError, match='Secure Channel'):
        keycard.get_challenge(32)

    assert transport.sent == sent


@pytest.mark.parametrize('length', [0, 256, -1])
def test_get_challenge_refuses_a_length_without_sending(length):
    transport = FailingOnce(V4Card())
    keycard = keycard_for(transport)
    keycard.init(PIN, PUK)
    sent = transport.sent

    with pytest.raises(ValueError, match='between 1 and 255'):
        keycard.get_challenge(length)

    assert transport.sent == sent


def test_get_challenge_refuses_a_short_reply():
    card = V4Card()
    keycard = keycard_for(card)
    keycard.init(PIN, PUK)
    card.replies[constants.INS_GET_CHALLENGE] = (bytes(31), 0x9000)

    with pytest.raises(InvalidResponseError, match='Expected 32'):
        keycard.get_challenge(32)


@pytest.mark.parametrize('channel_open', [True, False])
def test_ident_is_refused_without_sending(channel_open):
    transport = FailingOnce(V4Card())
    keycard = keycard_for(transport)
    if channel_open:
        keycard.open_secure_channel()
    sent = transport.sent

    with pytest.raises(UnsupportedByAppletError, match='identity_certificate'):
        keycard.ident(bytes(32))

    assert transport.sent == sent


def test_factory_reset_is_sent_plain_with_a_channel_open():
    transport = FailingOnce(V4Card())
    keycard = keycard_for(transport)
    keycard.init(PIN, PUK)

    keycard.factory_reset()

    assert transport.apdus[-1] == bytes([0x80, 0xFD, 0xAA, 0x55, 0x00])


def v1_only_keycard(state):
    transport = FailingOnce(V4Card())
    keycard = keycard_for(transport)
    if state == 'not-initialized':
        keycard.open_secure_channel()
        keycard.state.pin_verified()
        return keycard, transport
    keycard.init(PIN, PUK)
    if state == 'ready':
        keycard.verify_pin(PIN)
    elif state == 'channel-closed':
        keycard.select()
    elif state == 'channel-lost':
        transport.error = ConnectionError('reader gone')
        with pytest.raises(ConnectionError):
            keycard.status
        assert keycard.state.is_secure_channel_lost
    return keycard, transport


@pytest.mark.parametrize('call', [
    lambda keycard: keycard.derive_key("m/44'"),
    lambda keycard: keycard.pair(bytes(32)),
    lambda keycard: keycard.unpair(0),
    lambda keycard: keycard.unpair_others(),
    lambda keycard: keycard.set_pinless_path("m/44'"),
    lambda keycard: keycard.change_pairing_secret(bytes(32)),
    lambda keycard: keycard.get_key_path,
    lambda keycard: keycard.sign_pinless(bytes(32)),
    lambda keycard: keycard.sign_with_path(
        bytes(32), "m/44'", make_current=True),
    lambda keycard: keycard.export_key(
        DerivationOption.DERIVE, True, "m/44'", make_current=True),
    lambda keycard: keycard.export_key(
        DerivationOption.DERIVE_AND_MAKE_CURRENT, True, "m/44'"),
], ids=[
    'derive_key', 'pair', 'unpair', 'unpair_others', 'set_pinless_path',
    'change_pairing_secret', 'get_key_path',
    'sign_pinless', 'sign_with_path-make_current',
    'export_key-make_current', 'export_key-derive_and_make_current',
])
@pytest.mark.parametrize('state', [
    'ready', 'pin-not-verified', 'channel-closed', 'channel-lost',
    'not-initialized'])
def test_secure_channel_v1_calls_refused_on_v2_without_sending(call, state):
    keycard, transport = v1_only_keycard(state)
    sent = transport.sent

    with pytest.raises(UnsupportedByAppletError, match='Secure Channel V1'):
        call(keycard)

    assert transport.sent == sent


@pytest.mark.parametrize('call,ins', [
    (lambda keycard: keycard.change_pin('654321'),
     constants.INS_CHANGE_SECRET),
    (lambda keycard: keycard.status, constants.INS_GET_STATUS),
    (lambda keycard: keycard.export_key(
        DerivationOption.DERIVE, True, "m/44'"), constants.INS_EXPORT_KEY),
], ids=['change_pin', 'status', 'export_key'])
def test_other_options_reach_a_v2_card(call, ins):
    keycard, transport = v1_only_keycard('ready')
    card = transport.card
    before = len(card.inner_apdus)

    with contextlib.suppress(APDUError):
        call(keycard)

    assert [apdu[1] for apdu in card.inner_apdus[before:]] == [ins]


def verified_keycard(card):
    keycard = keycard_for(card)
    keycard.init(PIN, PUK)
    keycard.verify_pin(PIN)
    return keycard


def secure_apdu(ins, p1, data):
    return bytes([0x80, ins, p1, 0x00, len(data)]) + data


# LEZ key_protocol child_keys_generation vector (m/42).
ASK = bytes.fromhex(
    'b5b269be1c60ae3e419d8285394009f8d057d3b97cc2b594f3193f232641304a')
NSK = bytes.fromhex(
    '095f03b99a49b41ff1c18d0df748d2c61d272195ee9d328aa2e346a45da953e7')
VSK_D = bytes.fromhex(
    '7aa7eded56a201924f0aa0413d4d0841f1f790996d861407e534f91e206d1770')
VSK_Z = bytes.fromhex(
    '70a881757fa0496e15a452d5fd870b1ad53578c7fe8f1ca9aabb5c0c2bd9813a')
LEE_REPLY = tlv(0xA1, tlv(0x84, ASK) + tlv(0x83, NSK) + tlv(0x85, VSK_D)
                + tlv(0x86, VSK_Z))


def test_export_lee_sends_the_path():
    card = V4Card()
    keycard = verified_keycard(card)
    card.replies[constants.INS_EXPORT_LEE] = (LEE_REPLY, 0x9000)

    keys = keycard.export_lee('m/42')

    assert keys == LeeKeys(ask=ASK, nsk=NSK, vsk_d=VSK_D, vsk_z=VSK_Z)
    assert card.inner_apdus[-1] == secure_apdu(
        constants.INS_EXPORT_LEE, 0x00, KeyPath('m/42').data)


def test_export_lee_exports_the_master_keys_by_default():
    card = V4Card()
    keycard = verified_keycard(card)
    card.replies[constants.INS_EXPORT_LEE] = (LEE_REPLY, 0x9000)

    keycard.export_lee()

    assert card.inner_apdus[-1] == secure_apdu(
        constants.INS_EXPORT_LEE, 0x00, b'')


@pytest.mark.parametrize('path', ['../0', './0', '0/1'])
def test_export_lee_starts_at_master_before_sending(path):
    card = V4Card()
    keycard = verified_keycard(card)
    sent = len(card.inner_apdus)

    with pytest.raises(ValueError, match='must start at m'):
        keycard.export_lee(path)

    assert len(card.inner_apdus) == sent


def test_export_lee_reply_without_the_template_raises():
    card = V4Card()
    keycard = verified_keycard(card)
    card.replies[constants.INS_EXPORT_LEE] = (b'\x80\x01\x00', 0x9000)

    with pytest.raises(InvalidResponseError, match='No template 0xA1'):
        keycard.export_lee()


BIP85_PATH = "m/83696968'/0'/0'"
# BIP-85 test case 1.
ENTROPY = bytes.fromhex(
    'efecfbccffea313214232d29e71563d941229afb4338c21f9517c41aaa0d16f0'
    '0b83d2a09ef747e7a64e8e2bd5a14869e693da66ce94ac2da570ab7ee48618f7')


@pytest.mark.parametrize('length', [1, 16, 32, 64])
def test_export_bip85_sends_the_length_and_path(length):
    card = V4Card()
    keycard = verified_keycard(card)
    card.replies[constants.INS_EXPORT_BIP85] = (ENTROPY[:length], 0x9000)

    assert keycard.export_bip85(BIP85_PATH, length) == ENTROPY[:length]

    assert card.inner_apdus[-1] == secure_apdu(
        constants.INS_EXPORT_BIP85, length, KeyPath(BIP85_PATH).data)


@pytest.mark.parametrize('length', [0, 65, -1])
def test_export_bip85_checks_the_length_before_sending(length):
    card = V4Card()
    keycard = verified_keycard(card)
    sent = len(card.inner_apdus)

    with pytest.raises(ValueError, match='between 1 and 64'):
        keycard.export_bip85(BIP85_PATH, length)

    assert len(card.inner_apdus) == sent


@pytest.mark.parametrize(
    'path', ['../0', "../0'", "./0'", "83696968'/0'/0'"])
def test_export_bip85_starts_at_master_before_sending(path):
    card = V4Card()
    keycard = verified_keycard(card)
    sent = len(card.inner_apdus)

    with pytest.raises(ValueError, match='must start at m'):
        keycard.export_bip85(path, 32)

    assert len(card.inner_apdus) == sent


def test_export_bip85_short_reply_raises():
    card = V4Card()
    keycard = verified_keycard(card)
    card.replies[constants.INS_EXPORT_BIP85] = (ENTROPY[:31], 0x9000)

    with pytest.raises(InvalidResponseError, match='Expected 32'):
        keycard.export_bip85(BIP85_PATH, 32)


PEER = ec.derive_private_key(1, ec.SECP256K1()).public_key()
PEER_KEY = PEER.public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)
ECDH_PATH = "m/44'/1237'/0'/0/0"
SECRET = b'\x22' * 32


@pytest.mark.parametrize('public_key', [
    PEER_KEY,
    PEER.public_bytes(Encoding.X962, PublicFormat.CompressedPoint),
    PEER_KEY[1:33],
], ids=['uncompressed', 'compressed', 'x-only'])
def test_ecdh_sends_the_uncompressed_peer_key_and_path(public_key):
    card = V4Card()
    keycard = verified_keycard(card)
    card.replies[constants.INS_ECDH] = (SECRET, 0x9000)

    assert keycard.ecdh(public_key, ECDH_PATH) == SECRET

    assert card.inner_apdus[-1] == secure_apdu(
        constants.INS_ECDH, 0x01, PEER_KEY + KeyPath(ECDH_PATH).data)


@pytest.mark.parametrize('public_key', [
    PEER_KEY[:-1],
    PEER_KEY + b'\x00',
    PEER_KEY[1:32],
    b'\x04' + bytes(64),
    b'\x02' + b'\xff' * 32,
])
def test_ecdh_checks_the_peer_key_before_sending(public_key):
    card = V4Card()
    keycard = verified_keycard(card)
    sent = len(card.inner_apdus)

    with pytest.raises(ValueError):
        keycard.ecdh(public_key, ECDH_PATH)

    assert len(card.inner_apdus) == sent


@pytest.mark.parametrize(
    'path', ['../0', '../0/0', './0', "44'/1237'/0'/0/0"])
def test_ecdh_starts_at_master_before_sending(path):
    card = V4Card()
    keycard = verified_keycard(card)
    sent = len(card.inner_apdus)

    with pytest.raises(ValueError, match='must start at m'):
        keycard.ecdh(PEER_KEY, path)

    assert len(card.inner_apdus) == sent


def test_ecdh_short_reply_raises():
    card = V4Card()
    keycard = verified_keycard(card)
    card.replies[constants.INS_ECDH] = (SECRET[:31], 0x9000)

    with pytest.raises(InvalidResponseError, match='32-byte'):
        keycard.ecdh(PEER_KEY, ECDH_PATH)


APPLET_4_CALLS = [
    lambda keycard: keycard.export_lee(),
    lambda keycard: keycard.export_bip85(BIP85_PATH, 32),
    lambda keycard: keycard.ecdh(PEER_KEY, ECDH_PATH),
]
APPLET_4_IDS = ['export_lee', 'export_bip85', 'ecdh']


@pytest.mark.parametrize('call', APPLET_4_CALLS, ids=APPLET_4_IDS)
def test_applet_4_commands_need_a_verified_pin_before_sending(call):
    card = V4Card()
    keycard = keycard_for(card)
    keycard.init(PIN, PUK)
    sent = len(card.inner_apdus)

    with pytest.raises(PINNotVerifiedError, match='PIN'):
        call(keycard)

    assert len(card.inner_apdus) == sent


SCHNORR = constants.SigningAlgorithm.SCHNORR_BIP340
SCHNORR_PUBLIC_KEY = b'\x04' + b'\x11' * 64
SCHNORR_SIGNATURE = b'\x00' + b'\x22' * 31 + b'\x33' * 32
SCHNORR_REPLY = signature_template(
    b'\x80\x41' + SCHNORR_PUBLIC_KEY, b'\x88\x40' + SCHNORR_SIGNATURE)
DIGEST = b'\xAA' * 32


@pytest.mark.parametrize('tweak', [None, b'\x07' * 32])
@pytest.mark.parametrize('call,path', [
    (lambda keycard, tweak: keycard.sign(DIGEST, SCHNORR, tweak), 'm'),
    (
        lambda keycard, tweak: keycard.sign_with_path(
            DIGEST, "m/86'/0'/0'/0/0", algorithm=SCHNORR, tweak=tweak),
        "m/86'/0'/0'/0/0",
    ),
], ids=['current', 'with_path'])
def test_sign_schnorr_sends_tweak_before_path(call, path, tweak):
    card = V4Card()
    keycard = verified_keycard(card)
    card.replies[constants.INS_SIGN] = (SCHNORR_REPLY, 0x9000)

    result = call(keycard, tweak)

    data = DIGEST + (tweak or bytes(32)) + KeyPath(path).data
    assert card.inner_apdus[-1] == (
        bytes([0x80, constants.INS_SIGN, DerivationOption.DERIVE, SCHNORR,
               len(data)]) + data)
    assert result.algo == SCHNORR
    assert result.signature == SCHNORR_SIGNATURE
    assert result.public_key == SCHNORR_PUBLIC_KEY
    assert result.recovery_id is None


@pytest.mark.parametrize('path', ['../0', './0', "44'/0"])
def test_sign_with_path_starts_at_master_before_sending(path):
    card = V4Card()
    keycard = verified_keycard(card)
    card.inner_apdus.clear()

    with pytest.raises(ValueError, match='must start at m'):
        keycard.sign_with_path(bytes(32), path)

    assert card.inner_apdus == []


NDEF = (298).to_bytes(2, 'big') + bytes(range(256)) + bytes(42)


@pytest.mark.parametrize('slot', [constants.StorageSlot.NDEF, 1],
                         ids=['member', 'int'])
def test_get_data_reads_ndef_in_segments(slot):
    card = V4Card()
    keycard = verified_keycard(card)
    card.data[1] = NDEF
    before = len(card.inner_apdus)

    assert keycard.get_data(slot) == NDEF

    assert card.inner_apdus[before:] == [
        bytes.fromhex('80CA010000'), bytes.fromhex('80CA013D00')]


def test_get_data_reads_a_short_ndef_file_once():
    card = V4Card()
    keycard = verified_keycard(card)
    card.data[1] = b'\x00\x03abc' + bytes(3)
    before = len(card.inner_apdus)

    assert keycard.get_data(constants.StorageSlot.NDEF) == b'\x00\x03abc'

    assert len(card.inner_apdus) == before + 1


@pytest.mark.parametrize('data,match', [
    (b'\x00', 'length header'),
    (b'\x01\x00' + bytes(3), 'not aligned'),
    ((300).to_bytes(2, 'big') + bytes(242), 'empty NDEF segment'),
], ids=['header', 'aligned', 'empty'])
def test_get_data_refuses_malformed_ndef(data, match):
    card = V4Card()
    keycard = verified_keycard(card)
    card.data[1] = data

    with pytest.raises(InvalidResponseError, match=match):
        keycard.get_data(constants.StorageSlot.NDEF)


def test_store_data_sends_ndef_in_chunks():
    card = V4Card()
    keycard = verified_keycard(card)
    card.replies[constants.INS_STORE_DATA] = (b'', 0x9000)
    before = len(card.inner_apdus)

    keycard.store_data(NDEF, constants.StorageSlot.NDEF)

    assert card.inner_apdus[before:] == [
        bytes.fromhex('80E20100DC') + NDEF[:220],
        bytes.fromhex('80E2013750') + NDEF[220:],
    ]
