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
    source=DerivationSource.MASTER,
    version=V1,
    export_option=PUBLIC_ONLY,
):
    return export_key.request(
        derivation_option, export_option, keypath, make_current, source,
        version)


def extended(keypath, version=V1):
    return request(
        DerivationOption.DERIVE, keypath, version=version,
        export_option=EXTENDED_PUBLIC)


def test_export_key_current_without_a_path():
    assert request(DerivationOption.CURRENT, None) == (0x00, b'')


def test_export_key_with_path_string_made_current():
    assert request(DerivationOption.DERIVE, PATH, make_current=True) == (
        0x02, KeyPath(PATH).data)


def test_export_key_invalid_keypath_length_bytes():
    with pytest.raises(
        ValueError,
        match="Byte keypath must be a multiple of 4"
    ):
        request(
            DerivationOption.DERIVE, b'\x01\x02\x03',
            source=DerivationSource.PARENT)


def test_export_key_requires_keypath_if_not_current():
    with pytest.raises(
        ValueError,
        match="Keypath required unless using CURRENT derivation"
    ):
        request(
            DerivationOption.DERIVE, None, source=DerivationSource.CURRENT)


def test_export_key_invalid_keypath_type():
    with pytest.raises(TypeError, match="Keypath must be a string or bytes"):
        request(
            DerivationOption.DERIVE, 123, source=DerivationSource.CURRENT)


@pytest.mark.parametrize('path, source', [
    ('./0', 0x80), ('../0', 0x40), ('0', 0x80), ('m/0', 0x00)])
def test_export_key_takes_source_from_path_string(path, source):
    assert request(DerivationOption.DERIVE, path) == (
        DerivationOption.DERIVE | source, KeyPath(path).data)


def test_export_key_source_agrees_with_path_string():
    p1, _ = request(
        DerivationOption.DERIVE, '0', source=DerivationSource.CURRENT)

    assert p1 == 0x81


@pytest.mark.parametrize('path, source', [
    ('m/0', DerivationSource.CURRENT),
    ('./0', DerivationSource.PARENT),
    ('../0', DerivationSource.CURRENT),
])
def test_export_key_source_differs_from_path_string(path, source):
    with pytest.raises(ValueError, match='starts at'):
        request(DerivationOption.DERIVE, path, source=source)


@pytest.mark.parametrize('path, source', [
    ('./0', DerivationSource.MASTER),
    ('../0', DerivationSource.MASTER),
    ('0', DerivationSource.MASTER),
    (bytes(4), DerivationSource.CURRENT),
])
def test_export_key_on_v2_starts_at_master(path, source):
    with pytest.raises(ValueError, match='start at m'):
        request(DerivationOption.DERIVE, path, source=source, version=V2)


def test_export_key_on_v2_from_master():
    assert request(DerivationOption.DERIVE, 'm/0', version=V2) == (
        0x01, KeyPath('m/0').data)


@pytest.mark.parametrize('keypath', [
    "m/44'/60'/0'",
    bytes.fromhex('8000002c8000003c80000000'),
], ids=['string', 'bytes'])
@pytest.mark.parametrize('version', [V1, V2])
def test_export_extended_public_key(keypath, version):
    assert extended(keypath, version) == (
        DerivationOption.DERIVE,
        bytes.fromhex('8000002c8000003c80000000'))


def test_export_extended_public_key_from_the_current_key():
    assert extended('./0') == (
        DerivationOption.DERIVE | DerivationSource.CURRENT, bytes(4))


@pytest.mark.parametrize('keypath', ['m', '.', '..', b''])
def test_export_extended_public_key_needs_a_component(keypath):
    with pytest.raises(ValueError, match='at least one component'):
        extended(keypath)
