import pytest
from unittest.mock import MagicMock, patch

from keycard import CardState, constants
from keycard.apdu import APDUResponse
from keycard.exceptions import (
    APDUError,
    PINBlockedError,
    SecureChannelNotOpenError,
    UnsupportedByAppletError,
    WrongPINError,
    WrongPUKError,
)
from keycard.parsing.exported_key import ExportedKey
from keycard.keycard import KeyCard
from keycard.pairing import Pairing
from keycard.secure_channel import SecureChannelVersion
from keycard.transport import Transport

from tests.states import CARD_PUBLIC_KEY, application_info, open_session
from tests.v3_card import V3Card

PIN = '123456'
PUK = '123456789012'
PAIRING_SECRET = bytes(range(32))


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


def test_select_sets_card_pubkey():
    mock_info = MagicMock()
    mock_info.ecc_public_key = b'pubkey'
    with patch('keycard.keycard.commands.select', return_value=mock_info):
        kc = KeyCard(MagicMock())
        result = kc.select()
        assert kc.card_public_key == b'pubkey'
        assert result == mock_info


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
    with patch(
        'keycard.keycard.commands.open_secure_channel',
        return_value='session'
    ) as mock_osc:
        kc = KeyCard(MagicMock())
        kc.open_secure_channel()

    mock_osc.assert_called_once_with(kc)
    assert kc.session == 'session'


def test_failed_open_secure_channel_ends_the_v1_session_that_was_open():
    transport = MagicMock()
    transport.send_apdu.side_effect = ConnectionError('reader gone')
    kc = KeyCard(transport)
    kc.state.selected(application_info((3, 2)))
    kc.pairing = Pairing(0, bytes(32))
    kc.state.channel_opened(open_session())

    with pytest.raises(ConnectionError, match='reader gone'):
        kc.open_secure_channel()

    assert kc.session is None
    assert not kc.is_secure_channel_open
    transport.send_apdu.assert_called_once()


def v3_keycard(card):
    keycard = KeyCard(card)
    keycard.select()
    keycard.init(PIN, PUK, PAIRING_SECRET)
    keycard.select()
    keycard.pair(PAIRING_SECRET)
    keycard.open_secure_channel()
    return keycard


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
    with patch('keycard.keycard.commands.pair', return_value=(1, b'key')):
        kc = KeyCard(MagicMock())
        result = kc.pair(b'shared')

    assert result == Pairing(1, b'key')
    assert kc.pairing == result
    slot, key = result
    assert (slot, key) == (1, b'key')


def test_unpair_clears_own_pairing():
    kc = KeyCard(MagicMock())
    kc.pairing = Pairing(2, b'key')

    with patch('keycard.keycard.commands.unpair'):
        kc.unpair(1)
        assert kc.pairing == Pairing(2, b'key')
        kc.unpair(2)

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
    kc = KeyCard(MagicMock())

    with patch(
        'keycard.keycard.commands.verify_pin',
        side_effect=WrongPINError(0x63C2)
    ):
        assert kc.verify_pin('000000') is False

    assert not kc.is_pin_verified
    assert kc.pin_tries_left == 2


def test_verify_pin_rejected_clears_previous_verification():
    kc = KeyCard(MagicMock())

    with patch('keycard.keycard.commands.verify_pin', return_value=True):
        kc.verify_pin('123456')
    with patch(
        'keycard.keycard.commands.verify_pin',
        side_effect=WrongPINError(0x63C2)
    ):
        kc.verify_pin('000000')

    assert not kc.is_pin_verified


@pytest.mark.parametrize('error', [
    PINBlockedError(),
    APDUError(0x6A80),
])
def test_verify_pin_error_leaves_pin_unverified(error):
    kc = KeyCard(MagicMock())

    with patch('keycard.keycard.commands.verify_pin', return_value=True):
        kc.verify_pin('123456')
    with patch('keycard.keycard.commands.verify_pin', side_effect=error):
        with pytest.raises(type(error)):
            kc.verify_pin('123456')

    assert not kc.is_pin_verified


def test_unpair_delegates_call():
    transport = MagicMock()
    with patch('keycard.keycard.commands.unpair') as mock_unpair:
        kc = KeyCard(transport)
        kc.secure_session = 'sess'
        kc.unpair(2)
        mock_unpair.assert_called_once_with(kc,  2)


def _open_channel():
    channel = MagicMock()
    channel.is_open = True
    channel.wrap.return_value = b'wrapped apdu'
    channel.unwrap.return_value = b'plaintext'
    return channel


def test_send_secure_apdu_success():
    channel = _open_channel()
    mock_transport = MagicMock()
    response = APDUResponse(b'ciphertext', status_word=0x9000)
    mock_transport.send_apdu.return_value = response

    kc = KeyCard(mock_transport)
    kc.state.channel_opened(channel)

    result = kc.send_secure_apdu(0xA4, 0x01, 0x02, b'data')

    channel.wrap.assert_called_once_with(0xA4, 0x01, 0x02, b'data')
    mock_transport.send_apdu.assert_called_once_with(b'wrapped apdu')
    channel.unwrap.assert_called_once_with(response)
    assert result == b'plaintext'


def test_send_secure_apdu_propagates_channel_error():
    channel = _open_channel()
    channel.unwrap.side_effect = APDUError(0x6A84)

    kc = KeyCard(MagicMock())
    kc.state.channel_opened(channel)

    with pytest.raises(APDUError) as exc:
        kc.send_secure_apdu(0xA4, 0x00, 0x00, b'data')
    assert exc.value.sw == 0x6A84


def test_transport_error_closes_v1_session():
    transport = MagicMock()
    transport.send_apdu.side_effect = ConnectionError('reader gone')
    kc = KeyCard(transport)
    kc.state.selected(application_info((3, 2)))
    kc.state.channel_opened(open_session())

    with pytest.raises(ConnectionError, match='reader gone'):
        kc.status

    assert not kc.is_secure_channel_open
    with pytest.raises(SecureChannelNotOpenError):
        kc.status
    transport.send_apdu.assert_called_once()


def test_send_secure_apdu_requires_open_channel():
    kc = KeyCard(MagicMock())

    with pytest.raises(SecureChannelNotOpenError, match='not established'):
        kc.send_secure_apdu(0xA4, 0x00, 0x00, b'data')


def test_send_secure_apdu_requires_a_channel_that_is_open():
    kc = KeyCard(MagicMock())
    kc.state.channel_opened(MagicMock(is_open=False))

    with pytest.raises(SecureChannelNotOpenError, match='not established'):
        kc.send_secure_apdu(0xA4, 0x00, 0x00, b'data')


def test_status_after_the_channel_closed_raises():
    transport = MagicMock()
    kc = KeyCard(transport)
    kc.state.selected(application_info((3, 2)))
    kc.state.pin_verified()
    kc.state.channel_opened(MagicMock(is_open=False))

    with pytest.raises(SecureChannelNotOpenError, match='Secure Channel'):
        kc.status

    transport.send_apdu.assert_not_called()


@pytest.mark.parametrize('name', ['status', 'get_key_path'])
def test_status_requires_open_channel(name):
    transport = MagicMock()
    kc = KeyCard(transport)

    with pytest.raises(SecureChannelNotOpenError):
        getattr(kc, name)

    transport.send_apdu.assert_not_called()


def test_select_forgets_the_tries_left():
    kc = KeyCard(MagicMock())
    kc.state.pin_rejected(1)
    kc.state.puk_rejected(2)

    with patch('keycard.keycard.commands.select'):
        kc.select()

    assert (kc.pin_tries_left, kc.puk_tries_left) == (None, None)


def test_factory_reset_forgets_the_tries_left():
    kc = KeyCard(MagicMock())
    kc.state.pin_rejected(1)
    kc.state.puk_rejected(2)

    with patch('keycard.keycard.commands.factory_reset'):
        kc.factory_reset()

    assert (kc.pin_tries_left, kc.puk_tries_left) == (None, None)


def test_factory_reset_drops_the_pairing():
    transport = MagicMock()
    transport.send_apdu.return_value = APDUResponse(b'\x80\x00', 0x9000)
    kc = KeyCard(transport)
    kc.select()
    kc.pairing = Pairing(0, bytes(32))

    kc.factory_reset()

    assert kc.pairing is None


def test_factory_reset_refused_keeps_the_pairing():
    transport = MagicMock()
    transport.send_apdu.side_effect = [
        APDUResponse(b'\x80\x00', 0x9000), APDUResponse(b'', 0x6D00)]
    kc = KeyCard(transport)
    kc.select()
    kc.pairing = Pairing(0, bytes(32))

    with pytest.raises(APDUError):
        kc.factory_reset()

    assert kc.pairing == Pairing(0, bytes(32))


@pytest.mark.parametrize('status,lee_mode', [(0x33, True), (0x13, False)])
def test_select_reports_lee_mode(status, lee_mode):
    info = application_info((4, 0), status=status)
    with patch('keycard.keycard.commands.select', return_value=info):
        kc = KeyCard(MagicMock())
        kc.select()

    assert kc.is_lee_mode is lee_mode


def _card_in_lee_mode(lee_mode):
    kc = KeyCard(MagicMock())
    kc.state.selected(
        application_info((4, 0), status=0x33 if lee_mode else 0x13))
    return kc


@pytest.mark.parametrize('key_type,lee_mode', [
    (constants.LoadKeyType.LEE_SEED, True),
    (constants.LoadKeyType.BIP39_SEED, False),
    (constants.LoadKeyType.ECC, False),
])
def test_load_key_sets_lee_mode(key_type, lee_mode):
    kc = _card_in_lee_mode(not lee_mode)

    with patch('keycard.keycard.commands.load_key'):
        kc.load_key(key_type)

    assert kc.is_lee_mode is lee_mode


@pytest.mark.parametrize('lee_mode', [True, False])
def test_refused_load_key_keeps_lee_mode(lee_mode):
    kc = _card_in_lee_mode(lee_mode)
    key_type = (
        constants.LoadKeyType.ECC if lee_mode
        else constants.LoadKeyType.LEE_SEED)

    with patch(
        'keycard.keycard.commands.load_key', side_effect=APDUError(0x6A80)
    ):
        with pytest.raises(APDUError):
            kc.load_key(key_type)

    assert kc.is_lee_mode is lee_mode


@pytest.mark.parametrize('method', [
    'generate_key', 'remove_key', 'factory_reset'])
def test_key_change_leaves_lee_mode(method):
    kc = _card_in_lee_mode(True)

    with patch(f'keycard.keycard.commands.{method}'):
        getattr(kc, method)()

    assert not kc.is_lee_mode


@pytest.mark.parametrize('method', [
    'generate_key', 'remove_key', 'factory_reset'])
def test_refused_key_change_keeps_lee_mode(method):
    kc = _card_in_lee_mode(True)

    with patch(
        f'keycard.keycard.commands.{method}', side_effect=APDUError(0x6985)
    ):
        with pytest.raises(APDUError):
            getattr(kc, method)()

    assert kc.is_lee_mode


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


@pytest.mark.parametrize('call,command', [
    (lambda kc: kc.derive_key("m/44'"), 'derive_key'),
    (lambda kc: kc.set_pinless_path("m/44'"), 'set_pinless_path'),
    (lambda kc: kc.change_pairing_secret('secret'), 'change_secret'),
    (lambda kc: kc.get_key_path, 'get_status'),
    (lambda kc: kc.sign_pinless(bytes(32)), 'sign'),
    (
        lambda kc: kc.sign_with_path(bytes(32), "m/44'", make_current=True),
        'sign',
    ),
    (
        lambda kc: kc.export_key(
            constants.DerivationOption.DERIVE, True, "m/44'",
            make_current=True),
        'export_key',
    ),
], ids=[
    'derive_key', 'set_pinless_path', 'change_pairing_secret',
    'get_key_path', 'sign_pinless', 'sign_with_path-make_current',
    'export_key-make_current',
])
def test_current_key_operations_reach_a_v1_card(call, command):
    kc = _card_with_version(3, 2)
    kc.state.channel_opened(open_session())

    with patch(f'keycard.keycard.commands.{command}') as mock_command:
        call(kc)

    mock_command.assert_called_once()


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
    with patch('keycard.keycard.commands.unblock_pin'):
        kc = KeyCard(MagicMock())

        kc.unblock_pin('123456789012', '654321')

        assert kc.is_pin_verified


@pytest.mark.parametrize('verified', [True, False])
def test_unblock_pin_refused_while_not_blocked_keeps_verification(verified):
    with patch('keycard.keycard.commands.unblock_pin') as mock_unblock:
        mock_unblock.side_effect = APDUError(0x6985)
        kc = KeyCard(MagicMock())
        if verified:
            kc.state.pin_verified()

        with pytest.raises(APDUError):
            kc.unblock_pin('123456789012', '654321')

        assert kc.is_pin_verified is verified


@pytest.mark.parametrize('error', [
    WrongPUKError(0x63C4),
    APDUError(0x6A80),
], ids=['wrong_puk', 'other_error'])
def test_unblock_pin_refused_otherwise_clears_verification(error):
    with patch('keycard.keycard.commands.unblock_pin') as mock_unblock:
        mock_unblock.side_effect = error
        kc = KeyCard(MagicMock())
        kc.state.pin_verified()

        with pytest.raises(APDUError):
            kc.unblock_pin('123456789012', '654321')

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
