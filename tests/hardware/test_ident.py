import pytest

from keycard.exceptions import UnsupportedByAppletError
from keycard.secure_channel import SecureChannelVersion

pytestmark = [pytest.mark.card, pytest.mark.destructive]


def test_ident_with_the_channel_open(verified_keycard):
    keycard = verified_keycard

    if keycard.secure_channel_version == SecureChannelVersion.V2:
        with pytest.raises(UnsupportedByAppletError):
            keycard.ident()
        assert keycard.status.pin_retry_count > 0
        return

    through_channel = keycard.ident()
    assert keycard.status.pin_retry_count > 0
    keycard.select()

    assert keycard.ident() == through_channel
