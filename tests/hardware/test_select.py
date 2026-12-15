import pytest

from keycard.exceptions import APDUError, InvalidResponseError

from tests.hardware.conftest import PIN, SIMULATOR

pytestmark = pytest.mark.card


@pytest.mark.destructive
def test_each_instance_has_its_own_state(verified_keycard):
    if SIMULATOR is None:
        pytest.skip('a card may lack instance 2 or use it: simulator only')
    keycard = verified_keycard

    keycard.select(instance=2)
    assert not keycard.is_initialized
    assert keycard.pairing is None

    keycard.select(instance=1)
    assert keycard.is_initialized


@pytest.mark.destructive
def test_select_of_a_missing_instance_loses_the_channel(verified_keycard):
    keycard = verified_keycard

    with pytest.raises((APDUError, InvalidResponseError)):
        keycard.select(instance=255)

    assert keycard.state.is_secure_channel_lost
    keycard.select()
    keycard.open_secure_channel()
    assert keycard.verify_pin(PIN)
