import pytest
from keycard._commands import export_key
from keycard.constants import (
    DerivationOption,
    DerivationSource,
    KeyExportOption,
)
from keycard.parsing.keypath import KeyPath
from keycard.secure_channel import SecureChannelVersion

V1 = SecureChannelVersion.V1
V2 = SecureChannelVersion.V2
PATH = "m/44'/60'/0'/0/0"
PUBLIC_ONLY = KeyExportOption.PUBLIC_ONLY
EXTENDED_PUBLIC = KeyExportOption.EXTENDED_PUBLIC


def request(
    derivation_option,
    keypath,
    make_current=False,
    version=V1,
    export_option=PUBLIC_ONLY,
):
    return export_key.request(
        derivation_option, export_option, keypath, make_current, version)


def extended(keypath, version=V1):
    return request(
        DerivationOption.DERIVE, keypath, version=version,
        export_option=EXTENDED_PUBLIC)


def test_export_key_current_without_a_path():
    assert request(DerivationOption.CURRENT, None) == (0x00, b'')


def test_export_key_with_path_string_made_current():
    assert request(DerivationOption.DERIVE, PATH, make_current=True) == (
        0x02, KeyPath(PATH).data)


@pytest.mark.parametrize('keypath', [b'\x01\x02\x03', bytes(4)])
def test_export_key_byte_keypath_raises(keypath):
    with pytest.raises(TypeError, match="Path must be a string"):
        request(DerivationOption.DERIVE, keypath)


def test_export_key_requires_keypath_if_not_current():
    with pytest.raises(
        ValueError,
        match="Keypath required unless using CURRENT derivation"
    ):
        request(DerivationOption.DERIVE, None)


def test_export_key_invalid_keypath_type():
    with pytest.raises(TypeError, match="Path must be a string"):
        request(DerivationOption.DERIVE, 123)


@pytest.mark.parametrize('path, source', [
    ('./0', 0x80), ('../0', 0x40), ('0', 0x80), ('m/0', 0x00)])
def test_export_key_takes_source_from_path_string(path, source):
    assert request(DerivationOption.DERIVE, path) == (
        DerivationOption.DERIVE | source, KeyPath(path).data)


def test_export_key_takes_no_source():
    with pytest.raises(TypeError):
        export_key.request(
            DerivationOption.DERIVE, PUBLIC_ONLY, '0', False,
            DerivationSource.CURRENT, V1)


@pytest.mark.parametrize('path', ['./0', '../0', '0'])
def test_export_key_on_v2_starts_at_master(path):
    with pytest.raises(ValueError, match=f'Path {path!r} must start at m'):
        request(DerivationOption.DERIVE, path, version=V2)


def test_export_key_on_v2_from_master():
    assert request(DerivationOption.DERIVE, 'm/0', version=V2) == (
        0x01, KeyPath('m/0').data)


@pytest.mark.parametrize('version', [V1, V2])
def test_export_extended_public_key(version):
    assert extended("m/44'/60'/0'", version) == (
        DerivationOption.DERIVE,
        bytes.fromhex('8000002c8000003c80000000'))


@pytest.mark.parametrize('keypath', [
    bytes.fromhex('8000002c8000003c80000000'), b''])
def test_export_extended_public_key_byte_keypath_raises(keypath):
    with pytest.raises(TypeError, match='Path must be a string'):
        extended(keypath)


def test_export_extended_public_key_from_the_current_key():
    assert extended('./0') == (
        DerivationOption.DERIVE | DerivationSource.CURRENT, bytes(4))


@pytest.mark.parametrize('keypath', ['m', '.', '..'])
def test_export_extended_public_key_needs_a_component(keypath):
    with pytest.raises(ValueError, match='at least one component'):
        extended(keypath)
