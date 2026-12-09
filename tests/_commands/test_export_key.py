import pytest
from keycard import constants
from keycard._commands.export_key import (
    export_extended_public_key,
    export_key,
)
from keycard.constants import (
    DerivationOption,
    DerivationSource,
    KeyExportOption,
)
from keycard.exceptions import InvalidResponseError
from keycard.parsing.exported_key import ExportedKey
from keycard.parsing.keypath import KeyPath

from tests.states import card_state

KEY_TEMPLATE = b'\xA1\x43\x80\x41\x04' + b'\x01' * 64


def test_export_key_success_public_only(card):
    public_key = b'\x04' + b'\x01' * 64
    inner_tlv = b'\x80' + bytes([len(public_key)]) + public_key
    outer_tlv = b'\xA1' + bytes([len(inner_tlv)]) + inner_tlv
    card.send_secure_apdu.return_value = outer_tlv

    result = export_key(
        card,
        derivation_option=DerivationOption.CURRENT,
        public_only=True,
        keypath=None,
        make_current=False,
        source=DerivationSource.MASTER
    )

    assert isinstance(result, ExportedKey)
    assert result.public_key == public_key
    assert result.private_key is None
    assert result.chain_code is None


def test_export_key_with_path_string(card):
    public_key = b'\x04' + b'\x02' * 64
    inner_tlv = b'\x80' + bytes([len(public_key)]) + public_key
    outer_tlv = b'\xA1' + bytes([len(inner_tlv)]) + inner_tlv
    card.send_secure_apdu.return_value = outer_tlv

    result = export_key(
        card,
        derivation_option=DerivationOption.DERIVE,
        public_only=True,
        keypath="m/44'/60'/0'/0/0",
        make_current=True,
        source=DerivationSource.MASTER
    )

    assert isinstance(result, ExportedKey)
    assert result.public_key == public_key


def test_export_key_invalid_keypath_length_bytes(card):
    with pytest.raises(
        ValueError,
        match="Byte keypath must be a multiple of 4"
    ):
        export_key(
            card,
            derivation_option=DerivationOption.DERIVE,
            public_only=True,
            keypath=b'\x01\x02\x03',
            make_current=False,
            source=DerivationSource.PARENT
        )


def test_export_key_requires_keypath_if_not_current(card):
    with pytest.raises(
        ValueError,
        match="Keypath required unless using CURRENT derivation"
    ):
        export_key(
            card,
            derivation_option=DerivationOption.DERIVE,
            public_only=True,
            keypath=None,
            make_current=False,
            source=DerivationSource.CURRENT
        )


def test_export_key_invalid_keypath_type(card):
    with pytest.raises(TypeError, match="Keypath must be a string or bytes"):
        export_key(
            card,
            derivation_option=DerivationOption.DERIVE,
            public_only=True,
            keypath=123,
            make_current=False,
            source=DerivationSource.CURRENT
        )


def test_export_key_missing_keypair_template(card):
    card.send_secure_apdu.return_value = b'\xA0\x00'

    with pytest.raises(InvalidResponseError, match="No template 0xA1"):
        export_key(
            card,
            derivation_option=DerivationOption.CURRENT,
            public_only=True,
            keypath=None,
            make_current=False,
            source=DerivationSource.MASTER
        )


@pytest.mark.parametrize('path, source', [
    ('./0', 0x80), ('../0', 0x40), ('0', 0x80), ('m/0', 0x00)])
def test_export_key_takes_source_from_path_string(card, path, source):
    card.state = card_state(version=(3, 2))
    card.send_secure_apdu.return_value = KEY_TEMPLATE

    export_key(card, DerivationOption.DERIVE, True, path)

    card.send_secure_apdu.assert_called_once_with(
        ins=constants.INS_EXPORT_KEY,
        p1=DerivationOption.DERIVE | source,
        p2=KeyExportOption.PUBLIC_ONLY,
        data=KeyPath(path).data,
    )


def test_export_key_source_agrees_with_path_string(card):
    card.state = card_state(version=(3, 2))
    card.send_secure_apdu.return_value = KEY_TEMPLATE

    export_key(
        card, DerivationOption.DERIVE, True, '0',
        source=DerivationSource.CURRENT)

    assert card.send_secure_apdu.call_args.kwargs['p1'] == 0x81


@pytest.mark.parametrize('path, source', [
    ('m/0', DerivationSource.CURRENT),
    ('./0', DerivationSource.PARENT),
    ('../0', DerivationSource.CURRENT),
])
def test_export_key_source_differs_from_path_string(card, path, source):
    card.state = card_state(version=(3, 2))

    with pytest.raises(ValueError, match='starts at'):
        export_key(card, DerivationOption.DERIVE, True, path, source=source)

    card.send_secure_apdu.assert_not_called()


@pytest.mark.parametrize('path, source', [
    ('./0', DerivationSource.MASTER),
    ('../0', DerivationSource.MASTER),
    ('0', DerivationSource.MASTER),
    (bytes(4), DerivationSource.CURRENT),
])
def test_export_key_on_applet_4_starts_at_master(card, path, source):
    card.state = card_state(version=(4, 0))

    with pytest.raises(ValueError, match='start at m'):
        export_key(card, DerivationOption.DERIVE, True, path, source=source)

    card.send_secure_apdu.assert_not_called()


def test_export_key_on_applet_4_from_master(card):
    card.state = card_state(version=(4, 0))
    card.send_secure_apdu.return_value = KEY_TEMPLATE

    export_key(card, DerivationOption.DERIVE, True, 'm/0')

    assert card.send_secure_apdu.call_args.kwargs['p1'] == 0x01


@pytest.mark.parametrize('keypath', [
    "m/44'/60'/0'",
    bytes.fromhex('8000002c8000003c80000000'),
], ids=['string', 'bytes'])
def test_export_extended_public_key(card, keypath):
    public_key = b'\x04' + b'\x01' * 64
    chain_code = b'\x02' * 32
    card.send_secure_apdu.return_value = (
        b'\xA1\x65\x80\x41' + public_key + b'\x82\x20' + chain_code)

    result = export_extended_public_key(card, keypath)

    card.send_secure_apdu.assert_called_once_with(
        ins=constants.INS_EXPORT_KEY,
        p1=DerivationOption.DERIVE,
        p2=KeyExportOption.EXTENDED_PUBLIC,
        data=bytes.fromhex('8000002c8000003c80000000')
    )
    assert result == ExportedKey(public_key=public_key, chain_code=chain_code)
    assert result.is_extended


def test_export_extended_public_key_from_the_current_key(card):
    card.state = card_state(version=(3, 1))
    card.send_secure_apdu.return_value = KEY_TEMPLATE

    export_extended_public_key(card, './0')

    card.send_secure_apdu.assert_called_once_with(
        ins=constants.INS_EXPORT_KEY,
        p1=DerivationOption.DERIVE | DerivationSource.CURRENT,
        p2=KeyExportOption.EXTENDED_PUBLIC,
        data=bytes(4)
    )


@pytest.mark.parametrize('keypath', ['m', '.', '..', b''])
def test_export_extended_public_key_needs_a_component(card, keypath):
    with pytest.raises(ValueError, match='at least one component'):
        export_extended_public_key(card, keypath)

    card.send_secure_apdu.assert_not_called()
