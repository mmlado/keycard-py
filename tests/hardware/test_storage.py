import contextlib

import pytest

from keycard.constants import StorageSlot
from keycard.exceptions import APDUError
from keycard.parsing.metadata import Metadata
from keycard.secure_channel import SecureChannelVersion

pytestmark = [pytest.mark.card, pytest.mark.destructive]

PIN = '123456'
# Applet 3.x reads at most this much of the NDEF file.
V1_NDEF_READ = 223
# Earlier applets store at most 127 bytes in any slot.
CHUNKED_NDEF_VERSION = (3, 2)


def is_v2(keycard):
    return keycard.secure_channel_version == SecureChannelVersion.V2


def ndef_file(size):
    """An NDEF file of this many bytes, starting with its 2-byte length."""
    return (size - 2).to_bytes(2, 'big') + bytes(
        i % 251 for i in range(size - 2))


def read(keycard, slot):
    if slot == StorageSlot.NDEF and not is_v2(keycard):
        # In a channel 3.2 may overrun the APDU buffer; read NDEF in plain.
        keycard.select()
    return keycard.get_data(slot)


def unlock(keycard):
    if not keycard.is_secure_channel_open:
        keycard.open_secure_channel()
        keycard.verify_pin(PIN)


@contextlib.contextmanager
def written_back(keycard, slot):
    """Stores the slot's data again: FACTORY RESET keeps NDEF and CASH."""
    old = read(keycard, slot)
    if (slot == StorageSlot.NDEF
            and len(old) < 2 + int.from_bytes(old[:2], 'big')):
        pytest.skip('the NDEF file is longer than one read on applet 3.x')
    unlock(keycard)
    try:
        yield
    finally:
        unlock(keycard)
        keycard.store_data(old, slot)


@pytest.mark.parametrize('size', [0, 1, 127])
@pytest.mark.parametrize('slot', [StorageSlot.PUBLIC, StorageSlot.CASH])
def test_store_and_get_data(verified_keycard, slot, size):
    keycard = verified_keycard
    data = bytes(range(size))

    with written_back(keycard, slot):
        keycard.store_data(data, slot)

        assert keycard.get_data(slot) == data


@pytest.mark.parametrize('size', [2, 221, 245, 512])
def test_store_and_get_ndef(verified_keycard, size):
    keycard = verified_keycard
    if size > 127 and keycard.version < CHUNKED_NDEF_VERSION:
        pytest.skip('the applet stores at most 127 bytes of NDEF')
    file = ndef_file(size)

    with written_back(keycard, StorageSlot.NDEF):
        keycard.store_data(file, StorageSlot.NDEF)
        stored = read(keycard, StorageSlot.NDEF)

    assert stored == (file if is_v2(keycard) else file[:V1_NDEF_READ])


def test_store_and_get_metadata(verified_keycard):
    keycard = verified_keycard
    metadata = Metadata('Test card', {0, 1, 2, 300})

    keycard.store_data(metadata.to_bytes())

    assert Metadata.parse(keycard.get_data()) == metadata


def test_get_data_after_select(verified_keycard):
    keycard = verified_keycard
    # FACTORY RESET clears the public slot, so it needs no writing back.
    keycard.store_data(b'kept')

    keycard.select()

    if not is_v2(keycard):
        assert keycard.get_data() == b'kept'
        return
    with pytest.raises(APDUError) as excinfo:
        keycard.get_data()
    assert excinfo.value.sw == 0x6985
    keycard.open_secure_channel()
    assert keycard.get_data() == b'kept'
