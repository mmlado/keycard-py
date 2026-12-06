import pytest

from tests.hardware.conftest import PIN, PUK

pytestmark = [pytest.mark.card, pytest.mark.destructive]


def test_unblock_pin_leaves_the_pin_verified(verified_keycard):
    keycard = verified_keycard
    for _ in range(keycard.status['pin_retry_count'] - 1):
        assert not keycard.verify_pin('000000')
    with pytest.raises(RuntimeError):
        keycard.verify_pin('000000')

    keycard.unblock_pin(PUK, '654321')

    assert keycard.is_pin_verified
    keycard.change_pin(PIN)
