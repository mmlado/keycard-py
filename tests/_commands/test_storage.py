import pytest

from keycard._commands import storage
from keycard.constants import StorageSlot
from keycard.exceptions import InvalidResponseError

DATA = bytes(range(256)) * 2


@pytest.mark.parametrize('slot,version', [
    (StorageSlot.PUBLIC, (3, 2)),
    (StorageSlot.PUBLIC, (4, 0)),
    (StorageSlot.CASH, (3, 2)),
    (StorageSlot.NDEF, (3, 1)),
])
def test_store_one_request(slot, version):
    assert storage.store_requests(b'hello', slot, version) == [(0, b'hello')]


def test_store_the_largest_data():
    assert storage.store_requests(DATA[:127], StorageSlot.PUBLIC, (4, 0)) == [
        (0, DATA[:127])]


@pytest.mark.parametrize('slot', [StorageSlot.PUBLIC, StorageSlot.CASH])
def test_store_too_long_data(slot):
    with pytest.raises(ValueError, match='Data too long'):
        storage.store_requests(b'a' * 128, slot, (3, 2))


def test_store_ndef_before_3_2_has_the_short_limit():
    with pytest.raises(ValueError, match='^Data too long'):
        storage.store_requests(b'a' * 128, StorageSlot.NDEF, (3, 1))


@pytest.mark.parametrize('version', [(3, 2), (3, 5), (4, 0), (4, 1)])
def test_store_ndef_in_chunks(version):
    assert storage.store_requests(DATA[:300], StorageSlot.NDEF, version) == [
        (0, DATA[:220]),
        (55, DATA[220:300]),
    ]


def test_store_ndef_in_one_chunk():
    assert storage.store_requests(
        b'\x00\x03abc', StorageSlot.NDEF, (3, 2)) == [(0, b'\x00\x03abc')]


def test_store_ndef_of_the_largest_size():
    assert storage.store_requests(DATA, StorageSlot.NDEF, (3, 2)) == [
        (0, DATA[:220]),
        (55, DATA[220:440]),
        (110, DATA[440:]),
    ]


def test_store_empty_ndef_sends_one_chunk():
    assert storage.store_requests(b'', StorageSlot.NDEF, (3, 2)) == [(0, b'')]


def test_store_too_long_ndef():
    with pytest.raises(ValueError, match='NDEF data too long'):
        storage.store_requests(DATA + b'a', StorageSlot.NDEF, (3, 2))


@pytest.mark.parametrize('data', [b'', b'\x00'])
def test_ndef_next_needs_the_length_header(data):
    with pytest.raises(InvalidResponseError, match='length header'):
        storage.ndef_next(data)


def test_ndef_next_needs_aligned_data():
    with pytest.raises(InvalidResponseError, match='not aligned'):
        storage.ndef_next(b'\x01\x00' + bytes(3))


@pytest.mark.parametrize('data', [
    b'\x00\x03abc', b'\x00\x03abc' + bytes(3), b'\x00\x00'])
def test_ndef_next_ends_with_the_whole_file(data):
    assert storage.ndef_next(data) is None


def test_ndef_next_reads_on_after_the_first_segment():
    ndef = (298).to_bytes(2, 'big') + bytes(298)

    assert storage.ndef_next(ndef[:244]) == 61
    assert storage.ndef_next(ndef) is None


@pytest.mark.parametrize('data,file', [
    (b'\x00\x03abc', b'\x00\x03abc'),
    (b'\x00\x03abc' + bytes(3), b'\x00\x03abc'),
    (b'\x00\x00\xff', b'\x00\x00'),
])
def test_ndef_file_trims_to_the_length_header(data, file):
    assert storage.ndef_file(data) == file
