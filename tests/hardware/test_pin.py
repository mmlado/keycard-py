import pytest

from keycard.exceptions import PINBlockedError, WrongPUKError

from tests.hardware.conftest import PIN, PUK

pytestmark = [pytest.mark.card, pytest.mark.destructive]


def test_unblock_pin_leaves_the_pin_verified(verified_keycard):
    keycard = verified_keycard
    for _ in range(keycard.status['pin_retry_count'] - 1):
        assert not keycard.verify_pin('000000')
    with pytest.raises(PINBlockedError):
        keycard.verify_pin('000000')

    keycard.unblock_pin(PUK, '654321')

    assert keycard.is_pin_verified
    keycard.change_pin(PIN)


def test_tries_left_after_a_wrong_pin_and_a_wrong_puk(verified_keycard):
    keycard = verified_keycard
    status = keycard.status
    assert keycard.pin_tries_left is None

    for tries_left in reversed(range(1, status['pin_retry_count'])):
        assert not keycard.verify_pin('000000')
        assert keycard.pin_tries_left == tries_left
    with pytest.raises(PINBlockedError):
        keycard.verify_pin('000000')
    assert keycard.pin_tries_left == 0
    with pytest.raises(PINBlockedError):
        keycard.verify_pin(PIN)

    with pytest.raises(WrongPUKError):
        keycard.unblock_pin('000000000000', PIN)
    assert keycard.puk_tries_left == status['puk_retry_count'] - 1
    keycard.unblock_pin(PUK, PIN)

    assert (keycard.pin_tries_left, keycard.puk_tries_left) == (None, None)
    assert keycard.status['puk_retry_count'] == status['puk_retry_count']
