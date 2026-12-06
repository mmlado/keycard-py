import pytest

from keycard import constants
from keycard.exceptions import APDUError
from keycard.ident_applet import IdentApplet, create_identity
from keycard.keycard import KeyCard
from keycard.secure_channel import SecureChannelVersion

from tests.identity_helpers import TEST_CA_PRIVATE_KEY

pytestmark = [pytest.mark.card, pytest.mark.destructive]


def test_store_identity_certificate(new_card):
    applet = IdentApplet(new_card)
    certificate, private_key = create_identity(
        TEST_CA_PRIVATE_KEY.to_bytes(32, 'big'))

    assert applet.select() is None
    applet.store(certificate, private_key)

    assert applet.select() == certificate
    with pytest.raises(APDUError):
        applet.store(certificate, private_key)

    keycard = KeyCard(
        new_card, ca_public_keys=[constants.TEST_CA_PUBLIC_KEY])
    keycard.select()
    if keycard.secure_channel_version == SecureChannelVersion.V2:
        assert keycard.identity_certificate == certificate
        keycard.open_secure_channel()
        assert keycard.is_secure_channel_open
    else:
        assert keycard.ident() == constants.TEST_CA_PUBLIC_KEY


def test_applet_4_answers_nothing_without_a_certificate(new_card):
    keycard = KeyCard(new_card)
    try:
        keycard.select()
    except APDUError as error:
        assert error.sw == 0x6985
    else:
        assert keycard.secure_channel_version == SecureChannelVersion.V1
