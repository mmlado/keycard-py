import pytest
from keycard.parsing.keypath import KeyPath, parse
from keycard.constants import DerivationSource
from keycard.exceptions import InvalidResponseError


def test_keypath_from_string_master():
    path = KeyPath("m/44'/60'/0'/0/0")
    assert path.source == DerivationSource.MASTER
    assert path.data == bytes.fromhex(
        '8000002c8000003c800000000000000000000000')
    assert path.to_string() == "m/44'/60'/0'/0/0"


def test_keypath_from_string_parent():
    path = KeyPath('../1/2/3')
    assert path.source == DerivationSource.PARENT
    assert path.to_string() == '../1/2/3'


def test_keypath_from_string_current_default():
    path = KeyPath('1/2/3')
    assert path.source == DerivationSource.CURRENT
    assert path.to_string() == './1/2/3'


def test_keypath_from_string_parent_hardened():
    path = KeyPath("../44'/1")
    assert path.source == DerivationSource.PARENT
    assert path.data == bytes.fromhex('8000002c00000001')
    assert path.to_string() == "../44'/1"


@pytest.mark.parametrize('path', [bytes(4), bytearray(4), b'\x00\x01'])
def test_keypath_from_bytes_raises(path):
    with pytest.raises(TypeError, match="Path must be a string"):
        KeyPath(path)


def test_keypath_takes_no_source():
    with pytest.raises(TypeError):
        KeyPath('m/0', source=DerivationSource.PARENT)


def test_keypath_empty_string_raises():
    with pytest.raises(ValueError, match="Empty path"):
        KeyPath('')


def test_keypath_invalid_component():
    with pytest.raises(ValueError, match="Invalid component: abc"):
        KeyPath('m/abc')


@pytest.mark.parametrize('component', [
    "2147483648'",
    '2147483648',
    '4294967296',
    '٣',
    '²',
    "0''",
    '+1',
    '',
])
def test_keypath_component_not_an_index(component):
    with pytest.raises(ValueError) as error:
        KeyPath(f'm/{component}')
    assert f'Invalid component: {component}' in str(error.value)


def test_keypath_largest_indexes():
    assert KeyPath("m/2147483647'").data == bytes.fromhex('ffffffff')
    assert KeyPath('m/2147483647').data == bytes.fromhex('7fffffff')


def test_keypath_too_many_components():
    long_path = 'm/' + '/'.join('0' for _ in range(11))
    with pytest.raises(
            ValueError, match='^Too many components in key path$'):
        KeyPath(long_path)


def test_keypath_invalid_type():
    with pytest.raises(TypeError, match="Path must be a string$"):
        KeyPath(123)


@pytest.mark.parametrize('path, source', [
    ('m', DerivationSource.MASTER),
    ('..', DerivationSource.PARENT),
    ('.', DerivationSource.CURRENT),
    ('0', DerivationSource.CURRENT),
])
def test_keypath_starts_anywhere_without_from_master(path, source):
    assert KeyPath(path).source == source


def test_keypath_from_master_takes_m():
    path = KeyPath('m', from_master=True)
    assert path.source == DerivationSource.MASTER
    assert path.data == b''


@pytest.mark.parametrize('path', ['..', '.', '0', '../0', './0'])
def test_keypath_from_master_refuses_another_start(path):
    with pytest.raises(ValueError, match=f'^Path {path!r} must start at m$'):
        KeyPath(path, from_master=True)


def test_keypath_from_master_checks_components_first():
    with pytest.raises(ValueError, match='Invalid component'):
        KeyPath('../x', from_master=True)


def test_keypath_empty_string_with_allow_empty_is_the_master_key():
    path = KeyPath('', allow_empty=True)
    assert path.source == DerivationSource.MASTER
    assert path.data == b''


def test_keypath_empty_string_with_both_keywords_is_the_master_key():
    path = KeyPath('', from_master=True, allow_empty=True)
    assert path.source == DerivationSource.MASTER
    assert path.data == b''


def test_keypath_empty_string_without_allow_empty_raises():
    with pytest.raises(ValueError, match='^Empty path$'):
        KeyPath('', from_master=True)


@pytest.mark.parametrize('data,path', [
    (b'', 'm'),
    (
        bytes.fromhex('8000002c8000003c800000000000000000000000'),
        "m/44'/60'/0'/0/0",
    ),
    (bytes.fromhex('7fffffffffffffff'), "m/2147483647/2147483647'"),
])
def test_parse_writes_the_path_from_m(data, path):
    assert parse(data) == path


@pytest.mark.parametrize('path', ['m', "m/44'/60'/0'/0/0", "m/1/2'/3"])
def test_parse_reads_what_keypath_encodes(path):
    assert parse(KeyPath(path).data) == path


@pytest.mark.parametrize('length', [1, 3, 5, 41])
def test_parse_refuses_a_partial_component(length):
    with pytest.raises(InvalidResponseError, match=f'^Key path of {length} '):
        parse(bytes(length))
