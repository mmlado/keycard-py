import pytest

pytestmark = [pytest.mark.card, pytest.mark.destructive]


def test_status_tells_whether_a_key_is_loaded(verified_keycard):
    keycard = verified_keycard

    assert keycard.is_initialized
    assert keycard.status['has_master_key'] is False
    keycard.generate_key()
    assert keycard.status['has_master_key'] is True
    keycard.remove_key()
    assert keycard.status['has_master_key'] is False
