import pytest
from unittest.mock import MagicMock, patch

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import (
    Prehashed,
    decode_dss_signature,
)
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PublicFormat,
)

from keycard import CardState, constants
from keycard.apdu import APDUResponse
from keycard.exceptions import (
    APDUError,
    PINBlockedError,
    SecureChannelNotOpenError,
    UnsupportedByAppletError,
    WrongPUKError,
)
from keycard.parsing.exported_key import ExportedKey
from keycard.keycard import KeyCard
from keycard.pairing import Pairing
from keycard.secure_channel import SecureChannelV1, SecureChannelVersion
from keycard.transport import Transport

from tests.fakes import FailingOnce, tlv
from tests.states import CARD_PUBLIC_KEY, application_info, open_session
from tests.v3_card import V3Card

PIN = '123456'
PUK = '123456789012'
PAIRING_SECRET = bytes(range(32))
SEED = bytes(range(32))


def test_keycard_init_with_transport():
    transport = MagicMock(spec=Transport)
    kc = KeyCard(transport)
    assert kc.transport == transport
    assert kc.card_public_key is None
    assert kc.session is None


class RecordingTransport:
    def __init__(self):
        self.calls = []

    def connect(self):
        self.calls.append('connect')

    def disconnect(self):
        self.calls.append('disconnect')

    def send_apdu(self, apdu):
        raise AssertionError('no APDU expected')


def test_keycard_connects_and_disconnects_its_transport():
    transport = RecordingTransport()

    with KeyCard(transport):
        assert transport.calls == ['connect']

    assert transport.calls == ['connect', 'disconnect']


def selected_v3_keycard(card):
    keycard = KeyCard(card)
    keycard.select()
    return keycard


def v3_keycard(card):
    keycard = selected_v3_keycard(card)
    keycard.init(PIN, PUK, PAIRING_SECRET)
    keycard.select()
    keycard.pair(PAIRING_SECRET)
    keycard.open_secure_channel()
    return keycard


def verified_v3_keycard(card):
    keycard = v3_keycard(card)
    assert keycard.verify_pin(PIN)
    return keycard


def block_pin(keycard):
    assert not keycard.verify_pin('000000')
    assert not keycard.verify_pin('000000')
    with pytest.raises(PINBlockedError):
        keycard.verify_pin('000000')


def test_select_sets_card_pubkey():
    card = V3Card()
    kc = KeyCard(card)

    result = kc.select()

    public_key = card.key.public_key().public_bytes(
        Encoding.X962, PublicFormat.UncompressedPoint)
    assert kc.card_public_key == public_key
    assert result.ecc_public_key == public_key


def test_init_calls_command():
    transport = MagicMock()
    with patch('keycard.keycard.commands.init') as mock_init:
        kc = KeyCard(transport)
        kc.init(b'pin', b'puk', b'secret')
        mock_init.assert_called_once_with(
            kc, b'pin', b'puk', b'secret',
            pin_retries=None, puk_retries=None, alt_pin=None)


def test_ident_calls_command():
    with patch('keycard.keycard.commands.ident', return_value='identity') as m:
        kc = KeyCard(MagicMock())
        result = kc.ident(b'challenge')
        m.assert_called_once()
        assert result == 'identity'


def test_open_secure_channel_stores_session():
    kc = selected_v3_keycard(V3Card())
    kc.init(PIN, PUK, PAIRING_SECRET)
    kc.select()
    kc.pair(PAIRING_SECRET)

    kc.open_secure_channel()

    assert isinstance(kc.session, SecureChannelV1)
    assert kc.session.is_open


def test_failed_open_secure_channel_ends_the_v1_session_that_was_open():
    transport = FailingOnce(V3Card())
    kc = v3_keycard(transport)
    sent = transport.sent
    transport.error = ConnectionError('reader gone')

    with pytest.raises(ConnectionError, match='reader gone'):
        kc.open_secure_channel()

    assert kc.session is None
    assert not kc.is_secure_channel_open
    assert transport.sent == sent


class CorruptingOnce:
    """A transport that flips one bit of the next command's MAC."""

    def __init__(self, card):
        self.card = card
        self.corrupt = False
        self.responses = []

    def connect(self):
        self.card.connect()

    def disconnect(self):
        self.card.disconnect()

    def send_apdu(self, apdu):
        if self.corrupt:
            self.corrupt = False
            apdu = apdu[:5] + bytes([apdu[5] ^ 0x01]) + apdu[6:]
        response = self.card.send_apdu(apdu)
        self.responses.append(response)
        return response


def test_v1_flow_by_bytes():
    card = V3Card()
    keycard = KeyCard(card)

    keycard.select()
    assert keycard.is_selected
    assert not keycard.is_initialized
    assert keycard.secure_channel_version == SecureChannelVersion.V1
    key_before_init = keycard.card_public_key

    keycard.init(PIN, PUK, PAIRING_SECRET)
    assert keycard.is_initialized

    keycard.select()
    assert keycard.is_initialized
    assert keycard.version == (3, 2)
    assert keycard.card_public_key != key_before_init

    pairing = keycard.pair(PAIRING_SECRET)
    assert pairing.slot == 0
    assert keycard.pairing == pairing
    assert not keycard.is_secure_channel_open

    keycard.open_secure_channel()
    assert keycard.is_secure_channel_open
    assert not keycard.is_pin_verified

    assert keycard.verify_pin(PIN)
    assert keycard.is_pin_verified
    assert card.inner_apdus[-1] == b'\x80\x20\x00\x00\x06' + PIN.encode()


def test_instruction_the_card_rejects_is_answered_under_the_previous_iv():
    card = V3Card()
    keycard = v3_keycard(card)
    decrypted = len(card.inner_apdus)

    with pytest.raises(APDUError) as error:
        keycard.get_challenge(16)

    assert error.value.sw == 0x6D00
    assert len(card.inner_apdus) == decrypted
    assert keycard.verify_pin(PIN)


def test_bad_command_mac_is_answered_with_a_plain_6982():
    transport = CorruptingOnce(V3Card())
    keycard = v3_keycard(transport)
    transport.corrupt = True

    with pytest.raises(APDUError) as error:
        keycard.verify_pin(PIN)

    assert error.value.sw == 0x6982
    assert transport.responses[-1] == APDUResponse(b'', 0x6982)
    with pytest.raises(APDUError) as error:
        keycard.verify_pin(PIN)
    assert error.value.sw == 0x6985


def test_mutually_authenticate_on_an_open_channel_raises_6985():
    keycard = v3_keycard(V3Card())

    with pytest.raises(APDUError) as error:
        keycard.mutually_authenticate()

    assert error.value.sw == 0x6985
    assert keycard.verify_pin(PIN)


def test_pair_stores_and_returns_pairing():
    kc = selected_v3_keycard(V3Card())
    kc.init(PIN, PUK, PAIRING_SECRET)
    kc.select()

    result = kc.pair(PAIRING_SECRET)

    assert kc.pairing == result
    slot, key = result
    assert slot == 0
    assert len(key) == 32


def test_unpair_clears_own_pairing():
    kc = verified_v3_keycard(V3Card())
    pairing = kc.pairing
    assert pairing is not None

    kc.unpair(pairing.slot + 1)
    assert kc.pairing == pairing
    kc.unpair(pairing.slot)

    assert kc.pairing is None


def test_verify_pin_delegates_call_and_returns_result():
    with patch(
        'keycard.keycard.commands.verify_pin',
        return_value=True
    ) as mock_cmd:
        kc = KeyCard(MagicMock())
        kc.secure_session = 'sess'
        result = kc.verify_pin('1234')
        mock_cmd.assert_called_once_with(kc, b'1234')
        assert result is True
        assert kc.is_pin_verified


def test_verify_pin_rejected_leaves_pin_unverified():
    kc = v3_keycard(V3Card())

    assert kc.verify_pin('000000') is False

    assert not kc.is_pin_verified
    assert kc.pin_tries_left == 2


def test_verify_pin_rejected_clears_previous_verification():
    kc = verified_v3_keycard(V3Card())

    kc.verify_pin('000000')

    assert not kc.is_pin_verified


@pytest.mark.parametrize('blocked,pin,error', [
    (True, PIN, PINBlockedError),
    (False, '12345', APDUError),
], ids=['blocked', 'other_error'])
def test_verify_pin_error_leaves_pin_unverified(blocked, pin, error):
    card = V3Card()
    kc = verified_v3_keycard(card)
    if blocked:
        # Wrong PINs would end the verification this test starts from.
        card.pin_tries = 0

    with pytest.raises(error):
        kc.verify_pin(pin)

    assert not kc.is_pin_verified


def test_unpair_delegates_call():
    transport = MagicMock()
    with patch('keycard.keycard.commands.unpair') as mock_unpair:
        kc = KeyCard(transport)
        kc.secure_session = 'sess'
        kc.unpair(2)
        mock_unpair.assert_called_once_with(kc,  2)


def test_transport_error_closes_v1_session():
    transport = FailingOnce(V3Card())
    kc = v3_keycard(transport)
    transport.error = ConnectionError('reader gone')

    with pytest.raises(ConnectionError, match='reader gone'):
        kc.status

    assert not kc.is_secure_channel_open
    sent = transport.sent
    with pytest.raises(SecureChannelNotOpenError):
        kc.status
    assert transport.sent == sent


def test_send_secure_apdu_requires_open_channel():
    transport = FailingOnce(V3Card())
    kc = KeyCard(transport)

    with pytest.raises(SecureChannelNotOpenError, match='not established'):
        kc.send_secure_apdu(0xA4, 0x00, 0x00, b'data')

    assert transport.sent == 0


def test_send_secure_apdu_requires_a_channel_that_is_open():
    transport = FailingOnce(V3Card())
    kc = v3_keycard(transport)
    transport.error = ConnectionError('reader gone')
    with pytest.raises(ConnectionError):
        kc.status
    sent = transport.sent

    with pytest.raises(SecureChannelNotOpenError, match='not established'):
        kc.send_secure_apdu(0xA4, 0x00, 0x00, b'data')

    assert kc.session is not None
    assert transport.sent == sent


def test_status_after_the_channel_closed_raises():
    transport = FailingOnce(V3Card())
    kc = verified_v3_keycard(transport)
    transport.error = ConnectionError('reader gone')
    with pytest.raises(ConnectionError):
        kc.get_data()
    sent = transport.sent

    with pytest.raises(SecureChannelNotOpenError, match='Secure Channel'):
        kc.status

    assert transport.sent == sent


@pytest.mark.parametrize('name', ['status', 'get_key_path'])
def test_status_requires_open_channel(name):
    transport = FailingOnce(V3Card())
    kc = KeyCard(transport)

    with pytest.raises(SecureChannelNotOpenError):
        getattr(kc, name)

    assert transport.sent == 0


def reject_pin_and_puk(keycard):
    block_pin(keycard)
    with pytest.raises(WrongPUKError):
        keycard.unblock_pin('000000000000', '654321')
    assert (keycard.pin_tries_left, keycard.puk_tries_left) == (0, 4)


def test_select_forgets_the_tries_left():
    kc = v3_keycard(V3Card())
    reject_pin_and_puk(kc)

    kc.select()

    assert (kc.pin_tries_left, kc.puk_tries_left) == (None, None)


def test_factory_reset_forgets_the_tries_left():
    kc = v3_keycard(V3Card())
    reject_pin_and_puk(kc)

    kc.factory_reset()

    assert (kc.pin_tries_left, kc.puk_tries_left) == (None, None)


def test_factory_reset_drops_the_pairing():
    kc = v3_keycard(V3Card())
    assert kc.pairing is not None

    kc.factory_reset()

    assert kc.pairing is None


def test_factory_reset_refused_keeps_the_pairing():
    # 3.2 refuses FACTORY RESET before INIT.
    kc = selected_v3_keycard(V3Card())
    kc.pairing = Pairing(0, bytes(32))

    with pytest.raises(APDUError):
        kc.factory_reset()

    assert kc.pairing == Pairing(0, bytes(32))


def test_is_lee_mode_is_read_only():
    kc = KeyCard(MagicMock())

    with pytest.raises(AttributeError):
        kc.is_lee_mode = True


def _card_with_version(major, minor):
    kc = KeyCard(MagicMock())
    kc.state.selected(application_info((major, minor)))
    return kc


def test_secure_channel_version_before_select():
    assert KeyCard(MagicMock()).secure_channel_version is None


@pytest.mark.parametrize('version,expected', [
    ((3, 2), SecureChannelVersion.V1),
    ((4, 0), SecureChannelVersion.V2),
])
def test_secure_channel_version(version, expected):
    assert _card_with_version(*version).secure_channel_version == expected


@pytest.mark.parametrize('method,args', [
    ('pair', (b'secret',)),
    ('unpair', (0,)),
    ('mutually_authenticate', ()),
])
def test_v1_operations_raise_on_v2(method, args):
    kc = _card_with_version(4, 0)

    with pytest.raises(UnsupportedByAppletError, match='Secure Channel V1'):
        getattr(kc, method)(*args)

    kc.transport.send_apdu.assert_not_called()


@pytest.mark.parametrize('call', [
    lambda kc: kc.change_pairing_secret('secret'),
    lambda kc: kc.get_key_path,
    lambda kc: kc.export_key(
        constants.DerivationOption.DERIVE, True, "m/44'", make_current=True),
    lambda kc: kc.export_key(
        constants.DerivationOption.DERIVE_AND_MAKE_CURRENT, True, "m/44'"),
], ids=[
    'change_pairing_secret', 'get_key_path', 'export_key-make_current',
    'export_key-derive_and_make_current',
])
@pytest.mark.parametrize('initialized', [True, False])
def test_v1_options_raise_on_v2_before_other_needs(call, initialized):
    kc = KeyCard(MagicMock())
    kc.state.selected(application_info((4, 0), initialized=initialized))
    kc.state.channel_opened(open_session())

    with pytest.raises(UnsupportedByAppletError, match='Secure Channel V1'):
        call(kc)

    kc.transport.send_apdu.assert_not_called()


SIGNING_KEY = ec.derive_private_key(1, ec.SECP256K1())


def signature(digest):
    r, s = decode_dss_signature(
        SIGNING_KEY.sign(digest, ec.ECDSA(Prehashed(hashes.SHA256()))))
    public_key = SIGNING_KEY.public_key().public_bytes(
        Encoding.X962, PublicFormat.UncompressedPoint)
    integers = tlv(0x02, r.to_bytes(33, 'big')) + tlv(
        0x02, s.to_bytes(33, 'big'))
    return tlv(0xA0, tlv(0x80, public_key) + tlv(0x30, integers))


DIGEST = bytes(32)
SIGNATURE = signature(DIGEST)
EXPORTED_KEY = tlv(0xA1, tlv(0x80, CARD_PUBLIC_KEY))


@pytest.mark.parametrize('call,ins,reply', [
    (lambda kc: kc.derive_key("m/44'"), constants.INS_DERIVE_KEY, b''),
    (
        lambda kc: kc.set_pinless_path("m/44'"),
        constants.INS_SET_PINLESS_PATH, b'',
    ),
    (
        lambda kc: kc.change_pairing_secret('secret'),
        constants.INS_CHANGE_SECRET, b'',
    ),
    (lambda kc: kc.get_key_path, constants.INS_GET_STATUS, b''),
    (lambda kc: kc.sign_pinless(DIGEST), constants.INS_SIGN, SIGNATURE),
    (
        lambda kc: kc.sign_with_path(DIGEST, "m/44'", make_current=True),
        constants.INS_SIGN, SIGNATURE,
    ),
    (
        lambda kc: kc.export_key(
            constants.DerivationOption.DERIVE, True, "m/44'",
            make_current=True),
        constants.INS_EXPORT_KEY, EXPORTED_KEY,
    ),
], ids=[
    'derive_key', 'set_pinless_path', 'change_pairing_secret',
    'get_key_path', 'sign_pinless', 'sign_with_path-make_current',
    'export_key-make_current',
])
def test_current_key_operations_reach_a_v1_card(call, ins, reply):
    card = V3Card()
    kc = verified_v3_keycard(card)
    card.replies[ins] = (reply, 0x9000)

    call(kc)

    assert card.inner_apdus[-1][1] == ins


def test_unblock_pin_calls_command_with_bytes():
    with patch('keycard.keycard.commands.unblock_pin') as mock_unblock:
        kc = KeyCard(MagicMock())
        puk = b'123456789012'
        new_pin = b'654321'
        kc.unblock_pin(puk, new_pin)
        mock_unblock.assert_called_once_with(kc, puk + new_pin)


def test_unblock_pin_calls_command_with_str():
    with patch('keycard.keycard.commands.unblock_pin') as mock_unblock:
        kc = KeyCard(MagicMock())
        puk = '123456789012'
        new_pin = '654321'
        kc.unblock_pin(puk, new_pin)
        mock_unblock.assert_called_once_with(
            kc,
            (puk + new_pin).encode('utf-8')
        )


def test_unblock_pin_calls_command_with_mixed_types():
    with patch('keycard.keycard.commands.unblock_pin') as mock_unblock:
        kc = KeyCard(MagicMock())
        puk = '123456789012'
        new_pin = b'654321'
        kc.unblock_pin(puk, new_pin)
        mock_unblock.assert_called_once_with(kc, puk.encode('utf-8') + new_pin)


def test_unblock_pin_leaves_the_pin_verified():
    kc = v3_keycard(V3Card())
    block_pin(kc)

    kc.unblock_pin(PUK, '654321')

    assert kc.is_pin_verified


@pytest.mark.parametrize('verified', [True, False])
def test_unblock_pin_refused_while_not_blocked_keeps_verification(verified):
    kc = v3_keycard(V3Card())
    if verified:
        kc.verify_pin(PIN)

    with pytest.raises(APDUError) as error:
        kc.unblock_pin(PUK, '654321')

    assert error.value.sw == 0x6985
    assert kc.is_pin_verified is verified


@pytest.mark.parametrize('puk,error', [
    ('000000000000', WrongPUKError),
    (b'00000000000a', APDUError),
], ids=['wrong_puk', 'other_error'])
def test_unblock_pin_refused_otherwise_clears_verification(puk, error):
    card = V3Card()
    kc = verified_v3_keycard(card)
    # Wrong PINs would end the verification this test starts from.
    card.pin_tries = 0

    with pytest.raises(error):
        kc.unblock_pin(puk, '654321')

    assert not kc.is_pin_verified


def test_remove_key_calls_command():
    with patch('keycard.keycard.commands.remove_key') as mock_remove_key:
        kc = KeyCard(MagicMock())
        kc.remove_key()
        mock_remove_key.assert_called_once_with(kc)


def test_store_data_calls_command_with_default_slot():
    with patch('keycard.keycard.commands.store_data') as mock_store_data:
        kc = KeyCard(MagicMock())
        data = b'testdata'
        kc.store_data(data)
        mock_store_data.assert_called_once_with(
            kc, data, constants.StorageSlot.PUBLIC
        )


def test_store_data_calls_command_with_custom_slot():
    with patch('keycard.keycard.commands.store_data') as mock_store_data:
        kc = KeyCard(MagicMock())
        data = b'testdata'
        slot = MagicMock()
        kc.store_data(data, slot)
        mock_store_data.assert_called_once_with(kc, data, slot)


def test_store_data_raises_value_error_on_invalid_slot():
    with patch(
        'keycard.keycard.commands.store_data',
        side_effect=ValueError("Invalid slot")
    ):
        kc = KeyCard(MagicMock())
        with pytest.raises(ValueError, match="Invalid slot"):
            kc.store_data(b'testdata', slot="INVALID")


def test_store_data_raises_value_error_on_data_too_long():
    with patch(
        'keycard.keycard.commands.store_data',
        side_effect=ValueError("data is too long")
    ):
        kc = KeyCard(MagicMock())
        long_data = b'a' * 128
        with pytest.raises(ValueError, match="data is too long"):
            kc.store_data(long_data)


def test_get_data_calls_command_with_default_slot():
    with patch(
        'keycard.keycard.commands.get_data',
        return_value=b'data'
    ) as mock_get_data:
        kc = KeyCard(MagicMock())
        result = kc.get_data()
        mock_get_data.assert_called_once_with(kc, constants.StorageSlot.PUBLIC)
        assert result == b'data'


def test_get_data_calls_command_with_custom_slot():
    with patch(
        'keycard.keycard.commands.get_data',
        return_value=b'data'
    ) as mock_get_data:
        kc = KeyCard(MagicMock())
        slot = MagicMock()
        result = kc.get_data(slot)
        mock_get_data.assert_called_once_with(kc, slot)
        assert result == b'data'


def test_export_key_delegates_and_returns_result():
    mock_exported = MagicMock(spec=ExportedKey)
    with patch(
        'keycard.keycard.commands.export_key',
        return_value=mock_exported
    ) as mock_cmd:
        kc = KeyCard(MagicMock())
        result = kc.export_key(
            derivation_option=constants.DerivationOption.DERIVE,
            public_only=True,
            keypath="m/44'/60'/0'/0/0",
            make_current=True,
            source=constants.DerivationSource.PARENT
        )

        mock_cmd.assert_called_once_with(
            kc,
            derivation_option=constants.DerivationOption.DERIVE,
            public_only=True,
            keypath="m/44'/60'/0'/0/0",
            make_current=True,
            source=constants.DerivationSource.PARENT
        )
        assert result is mock_exported


def test_export_current_key_delegates_and_returns_result():
    mock_exported = MagicMock(spec=ExportedKey)
    with patch(
        'keycard.keycard.commands.export_key',
        return_value=mock_exported
    ) as mock_cmd:
        kc = KeyCard(MagicMock())
        result = kc.export_current_key(public_only=False)

        mock_cmd.assert_called_once_with(
            kc,
            derivation_option=constants.DerivationOption.CURRENT,
            public_only=False,
            keypath=None,
            make_current=False,
            source=constants.DerivationSource.MASTER
        )
        assert result is mock_exported


def test_export_extended_public_key_delegates_and_returns_result():
    mock_exported = MagicMock(spec=ExportedKey)
    with patch(
        'keycard.keycard.commands.export_extended_public_key',
        return_value=mock_exported
    ) as mock_cmd:
        kc = KeyCard(MagicMock())
        result = kc.export_extended_public_key("m/44'/60'/0'")

        mock_cmd.assert_called_once_with(kc, "m/44'/60'/0'")
        assert result is mock_exported


def test_sign_current_key():
    with patch("keycard.keycard.commands.sign") as mock_sign:
        card = KeyCard(MagicMock())
        digest = b"\xAA" * 32
        mock_sign.return_value = "signed"

        result = card.sign(digest)

        mock_sign.assert_called_once_with(
            card,
            digest,
            constants.DerivationOption.CURRENT,
            constants.SigningAlgorithm.ECDSA_SECP256K1,
            tweak=None
        )
        assert result == "signed"


def test_sign_schnorr_with_tweak():
    with patch("keycard.keycard.commands.sign") as mock_sign:
        card = KeyCard(MagicMock())
        digest = b"\xAA" * 32
        tweak = b"\x01" * 32

        card.sign(digest, constants.SigningAlgorithm.SCHNORR_BIP340, tweak)

        mock_sign.assert_called_once_with(
            card,
            digest,
            constants.DerivationOption.CURRENT,
            constants.SigningAlgorithm.SCHNORR_BIP340,
            tweak=tweak
        )


def test_sign_with_path():
    with patch("keycard.keycard.commands.sign") as mock_sign:
        card = KeyCard(MagicMock())
        digest = b"\xBB" * 32
        path = [0x8000002C, 0x8000003C, 0, 0, 0]  # m/44'/60'/0'/0/0
        mock_sign.return_value = "sig"

        result = card.sign_with_path(digest, path)

        mock_sign.assert_called_once_with(
            card,
            digest,
            constants.DerivationOption.DERIVE,
            constants.SigningAlgorithm.ECDSA_SECP256K1,
            derivation_path=path,
            tweak=None
        )
        assert result == "sig"


def test_sign_with_path_make_current():
    with patch("keycard.keycard.commands.sign") as mock_sign:
        card = KeyCard(MagicMock())
        digest = b"\xCC" * 32
        path = [0x8000002C, 0x8000003C, 0, 0, 0]
        mock_sign.return_value = "sig"

        result = card.sign_with_path(digest, path, make_current=True)

        mock_sign.assert_called_once_with(
            card,
            digest,
            constants.DerivationOption.DERIVE_AND_MAKE_CURRENT,
            constants.SigningAlgorithm.ECDSA_SECP256K1,
            derivation_path=path,
            tweak=None
        )
        assert result == "sig"


def test_sign_pinless():
    with patch("keycard.keycard.commands.sign") as mock_sign:
        card = KeyCard(MagicMock())
        digest = b"\xDD" * 32
        mock_sign.return_value = "sig"

        result = card.sign_pinless(digest)

        mock_sign.assert_called_once_with(
            card,
            digest,
            constants.DerivationOption.PINLESS
        )
        assert result == "sig"


def test_ecdh():
    with patch("keycard.keycard.commands.ecdh") as mock_ecdh:
        card = KeyCard(MagicMock())
        public_key = b"\x04" + b"\x11" * 64
        mock_ecdh.return_value = b"secret"

        result = card.ecdh(public_key, "m/44'/1237'/0'/0/0")

        mock_ecdh.assert_called_once_with(
            card, public_key, "m/44'/1237'/0'/0/0")
        assert result == b"secret"


def test_export_bip85():
    with patch("keycard.keycard.commands.export_bip85") as mock_export:
        card = KeyCard(MagicMock())
        mock_export.return_value = b"entropy"

        result = card.export_bip85("m/83696968'/0'/0'", 32)

        mock_export.assert_called_once_with(card, "m/83696968'/0'/0'", 32)
        assert result == b"entropy"


def test_export_lee():
    with patch("keycard.keycard.commands.export_lee") as mock_export_lee:
        card = KeyCard(MagicMock())
        mock_export_lee.return_value = "keys"

        result = card.export_lee("m/44'/60'")

        mock_export_lee.assert_called_once_with(card, "m/44'/60'")
        assert result == "keys"


def test_load_key_bip39_seed():
    with patch("keycard.keycard.commands.load_key") as mock_load_key:
        card = KeyCard(MagicMock())
        seed = b"\xAB" * 64
        mock_load_key.return_value = b"uid"

        result = card.load_key(
            key_type=constants.LoadKeyType.BIP39_SEED,
            bip39_seed=seed
        )

        mock_load_key.assert_called_once_with(
            card,
            key_type=constants.LoadKeyType.BIP39_SEED,
            public_key=None,
            private_key=None,
            chain_code=None,
            bip39_seed=seed
        )
        assert result == b"uid"


def test_load_key_ecc_pair():
    with patch("keycard.keycard.commands.load_key") as mock_load_key:
        card = KeyCard(MagicMock())
        pub = b"\x04" + b"\x01" * 64
        priv = b"\x02" * 32
        mock_load_key.return_value = b"uid"

        result = card.load_key(
            key_type=constants.LoadKeyType.ECC,
            public_key=pub,
            private_key=priv
        )

        mock_load_key.assert_called_once_with(
            card,
            key_type=constants.LoadKeyType.ECC,
            public_key=pub,
            private_key=priv,
            chain_code=None,
            bip39_seed=None
        )
        assert result == b"uid"


def test_load_key_extended():
    with patch("keycard.keycard.commands.load_key") as mock_load_key:
        card = KeyCard(MagicMock())
        pub = b"\x04" + b"\x01" * 64
        priv = b"\x02" * 32
        chain = b"\x00" * 32
        mock_load_key.return_value = b"uid"

        result = card.load_key(
            key_type=constants.LoadKeyType.EXTENDED_ECC,
            public_key=pub,
            private_key=priv,
            chain_code=chain
        )

        mock_load_key.assert_called_once_with(
            card,
            key_type=constants.LoadKeyType.EXTENDED_ECC,
            public_key=pub,
            private_key=priv,
            chain_code=chain,
            bip39_seed=None
        )
        assert result == b"uid"


def test_keycard_set_pinless_path():
    with patch("keycard.keycard.commands.set_pinless_path") as mock_cmd:
        card = KeyCard(MagicMock())
        card.set_pinless_path("m/44'/60'/0'/0/0")

        mock_cmd.assert_called_once_with(card, "m/44'/60'/0'/0/0")


def test_keycard_generate_mnemonic():
    with patch("keycard.keycard.commands.generate_mnemonic") as mock_cmd:
        card = KeyCard(None)
        mock_cmd.return_value = [0, 2047, 1337, 42]

        result = card.generate_mnemonic(checksum_size=6)

        mock_cmd.assert_called_once_with(card, 6)
        assert result == [0, 2047, 1337, 42]


def test_keycard_derive_key():
    with patch("keycard.keycard.commands.derive_key") as mock_cmd:
        card = KeyCard(MagicMock())
        card.derive_key("m/44'/60'/0'/0/0")

        mock_cmd.assert_called_once_with(card, "m/44'/60'/0'/0/0")


def test_state_is_a_card_state_that_cannot_be_replaced():
    kc = KeyCard(MagicMock())

    assert isinstance(kc.state, CardState)
    with pytest.raises(AttributeError):
        kc.state = CardState()


def test_properties_read_the_state():
    kc = KeyCard(MagicMock())
    session = open_session()
    kc.state.selected(application_info((3, 2)))
    kc.state.channel_opened(session)
    kc.state.paired(Pairing(1, bytes(32)))
    kc.state.pin_rejected(2)
    kc.state.puk_rejected(4)

    assert kc.is_selected
    assert kc.version == (3, 2)
    assert kc.secure_channel_version == SecureChannelVersion.V1
    assert kc.card_public_key == CARD_PUBLIC_KEY
    assert kc.identity_certificate is None
    assert kc.is_initialized
    assert kc.session is session
    assert kc.is_secure_channel_open
    assert not kc.is_pin_verified
    assert (kc.pin_tries_left, kc.puk_tries_left) == (2, 4)
    assert kc.pairing == Pairing(1, bytes(32))


@pytest.mark.parametrize('name', [
    'session', 'card_public_key', 'pin_tries_left', 'puk_tries_left'])
def test_attributes_from_the_card_cannot_be_assigned(name):
    kc = KeyCard(MagicMock())

    with pytest.raises(AttributeError):
        setattr(kc, name, None)


def test_assigning_pairing_reports_it_to_the_state():
    kc = KeyCard(MagicMock())

    kc.pairing = Pairing(3, b'key')

    assert kc.state.pairing == Pairing(3, b'key')
