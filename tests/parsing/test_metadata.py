import pytest

from keycard.exceptions import InvalidResponseError
from keycard.parsing.metadata import Metadata

# keycard-go, types/metadata_test.go
VECTOR = bytes.fromhex('23313233' '0000' '0403' '827a2801')
VECTOR_WALLETS = {0, 4, 5, 6, 7, 0x7A28, 0x7A29}


@pytest.mark.parametrize('data, metadata', [
    (VECTOR, Metadata('123', VECTOR_WALLETS)),
    (b'\x20', Metadata()),
    (b'\x24Card', Metadata('Card')),
    (b'\x23\xe2\x82\xac', Metadata('€')),
    (b'\x20\x7f\x00', Metadata(wallets={0x7F})),
    (b'\x20\x81\x80\x00', Metadata(wallets={0x80})),
    (b'\x20\x81\xff\x00', Metadata(wallets={0xFF})),
    (b'\x20\x82\x01\x00\x00', Metadata(wallets={0x100})),
    (b'\x20\x83\x01\x00\x00\x00', Metadata(wallets={0x10000})),
    (b'\x20\x84\x01\x00\x00\x00\x00', Metadata(wallets={0x1000000})),
    (b'\x20\x84\xff\xff\xff\xfe\x01',
     Metadata(wallets={0xFFFFFFFE, 0xFFFFFFFF})),
    # CPython iterates {8, 1} as 8, 1, so this needs the sort.
    (b'\x20\x01\x00\x08\x00', Metadata(wallets={8, 1})),
    (b'\x20\x00\x81\x80', Metadata(wallets=set(range(0x81)))),
    (b'\x20\x00\x83\x01\x86\x9f', Metadata(wallets=set(range(100_000)))),
], ids=[
    'vector', 'empty', 'name only', 'name in UTF-8', 'largest in no length',
    'smallest in 1 byte', 'largest in 1 byte', '2 bytes', '3 bytes',
    '4 bytes', 'last wallet', 'ascending order', 'long range',
    'most wallets'])
def test_parse_and_to_bytes(data, metadata):
    assert Metadata.parse(data) == metadata
    assert metadata.to_bytes() == data


@pytest.mark.parametrize('data, metadata', [
    (b'\x3f' + b'n' * 31, Metadata('n' * 31)),
    (b'\x20\x05\x00\x01\x02\x02\x01', Metadata(wallets={1, 2, 3, 5})),
    (b'\x20\x82\x00\x05\x81\x00', Metadata(wallets={5})),
], ids=['name of 31 bytes', 'unordered, overlapping ranges',
        'numbers longer than needed'])
def test_parse_reads_what_to_bytes_does_not_write(data, metadata):
    assert Metadata.parse(data) == metadata


@pytest.mark.parametrize('data, match', [
    (b'', 'No metadata'),
    (b'\x03123', 'version 0, not 1'),
    (b'\x43123', 'version 2, not 1'),
    (b'\x2312', 'name is cut short'),
    (b'\x21\xff', 'name is not UTF-8'),
    (b'\x20\x00', 'number is cut short'),
    (b'\x20\x82\x01', 'number is cut short'),
    (b'\x20\x00\x84\x00\x00\x00', 'number is cut short'),
    (b'\x20\x80\x00', 'number is 0 bytes, not 1 to 4'),
    (b'\x20\x85\x00\x00\x00\x00\x01\x00', 'number is 5 bytes, not 1 to 4'),
    (b'\x20\x84\xff\xff\xff\xff\x01', 'wallet 4294967296 is over'),
    (b'\x20\x00\x83\x01\x86\xa0', 'more than 100000 wallets'),
    (b'\x20\x00\x84\xff\xff\xff\xff', 'more than 100000 wallets'),
    (b'\x20' + b'\x00\x82\xff\xff' * 2, 'more than 100000 wallets'),
], ids=[
    'no data', 'version 0', 'version 2', 'short name', 'name not UTF-8',
    'no count', 'short wallet', 'short count', 'number without bytes',
    'number of 5 bytes', 'wallet over 4 bytes', 'one wallet too many',
    'range of 2^32', 'too many in two ranges'])
def test_parse_refuses_malformed_data(data, match):
    with pytest.raises(InvalidResponseError, match=match):
        Metadata.parse(data)


def test_to_bytes_takes_a_name_of_20_bytes():
    assert Metadata('é' * 10).to_bytes() == b'\x34' + 'é'.encode() * 10


@pytest.mark.parametrize('metadata, match', [
    (Metadata('n' * 21), 'at most 20 bytes'),
    (Metadata('é' * 11), 'at most 20 bytes'),
    (Metadata(wallets={-1}), 'Wallet -1 is not between'),
    (Metadata(wallets={2 ** 32}), 'Wallet 4294967296 is not between'),
    (Metadata(wallets=set(range(100_001))), 'More than 100000 wallets'),
], ids=['21 characters', '22 bytes', 'negative wallet',
        'wallet over 4 bytes', 'too many wallets'])
def test_to_bytes_refuses(metadata, match):
    with pytest.raises(ValueError, match=match):
        metadata.to_bytes()
