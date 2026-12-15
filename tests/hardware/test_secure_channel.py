import pytest

from keycard import constants
from keycard.exceptions import (
    APDUError,
    InvalidStateError,
    UntrustedCardError,
)
from keycard.keycard import KeyCard
from keycard.pairing import Pairing
from keycard.secure_channel import SecureChannelVersion, channel_version

pytestmark = pytest.mark.card

PIN = '123456'
PUK = '987654321098'
PAIRING_SECRET = 'KeycardTest'


def test_secure_channel_version_matches_applet(keycard):
    assert keycard.secure_channel_version == channel_version(keycard.version)


def test_open_secure_channel_v2_and_read_status(keycard):
    if keycard.secure_channel_version != SecureChannelVersion.V2:
        pytest.skip('Secure Channel V2 only')

    keycard.open_secure_channel()

    assert keycard.is_secure_channel_open
    if keycard.is_initialized:
        status = keycard.status
        assert status.pin_retry_count == (
            keycard.state.application_info.pin_retries)


def test_untrusted_ca_rejected(keycard):
    if keycard.secure_channel_version != SecureChannelVersion.V2:
        pytest.skip('Secure Channel V2 only')

    untrusted = KeyCard(
        keycard.transport,
        ca_public_keys=[constants.OFFICIAL_CA_PUBLIC_KEY])
    untrusted.select()

    with pytest.raises(UntrustedCardError):
        untrusted.open_secure_channel()


@pytest.mark.destructive
def test_card_before_init_refuses_verify_pin(reset_keycard):
    keycard = reset_keycard
    if keycard.secure_channel_version != SecureChannelVersion.V2:
        pytest.skip('Secure Channel V2 only')

    keycard.open_secure_channel()

    with pytest.raises(InvalidStateError):
        keycard.verify_pin(PIN)
    keycard.select()
    assert not keycard.is_initialized


@pytest.mark.destructive
def test_reset_init_and_verify_pin(reset_keycard):
    keycard = reset_keycard
    v2 = keycard.secure_channel_version == SecureChannelVersion.V2

    if v2:
        keycard.init(PIN, PUK, pin_retries=5, puk_retries=10)
    else:
        keycard.init(
            PIN, PUK, PAIRING_SECRET, pin_retries=5, puk_retries=10)
        keycard.select()
        pairing = keycard.pair(PAIRING_SECRET)
        keycard.open_secure_channel()

    assert keycard.is_secure_channel_open
    assert keycard.verify_pin(PIN)
    status = keycard.status
    assert status.pin_retry_count == 5
    assert status.puk_retry_count == 10

    assert keycard.verify_pin('000000') is False
    assert not keycard.is_pin_verified
    with pytest.raises(APDUError) as excinfo:
        keycard.send_secure_apdu(
            ins=constants.INS_STORE_DATA, data=b'\x01x')
    assert excinfo.value.sw == 0x6985
    assert keycard.verify_pin(PIN)
    assert keycard.is_pin_verified
    keycard.send_secure_apdu(ins=constants.INS_STORE_DATA, data=b'\x01x')

    if not v2:
        keycard.unpair(pairing.slot)

    keycard.select()
    assert keycard.is_initialized
    if v2:
        assert keycard.state.application_info.pin_retries == 5
        keycard.open_secure_channel()
        assert keycard.verify_pin(PIN)


@pytest.mark.destructive
def test_init_with_the_most_pin_retries(reset_keycard):
    keycard = reset_keycard
    if keycard.secure_channel_version == SecureChannelVersion.V2:
        keycard.init(PIN, PUK, pin_retries=6)
    else:
        keycard.init(PIN, PUK, PAIRING_SECRET, pin_retries=10)

    keycard.select()
    assert keycard.is_initialized
    if keycard.secure_channel_version == SecureChannelVersion.V2:
        assert keycard.state.application_info.pin_retries == 6


@pytest.mark.destructive
def test_v1_open_the_card_refuses_leaves_plain_commands(verified_keycard):
    keycard = verified_keycard
    if keycard.secure_channel_version != SecureChannelVersion.V1:
        pytest.skip('Secure Channel V1 only')
    keycard.store_data(b'kept')
    keycard.select()
    keycard.pairing = Pairing(keycard.pairing.slot, bytes(32))

    with pytest.raises(APDUError) as excinfo:
        keycard.open_secure_channel()

    assert excinfo.value.sw == 0x6982
    assert not keycard.state.is_secure_channel_lost
    assert keycard.get_data() == b'kept'


@pytest.mark.destructive
def test_unpair_others_leaves_only_the_own_pairing(verified_keycard):
    keycard = verified_keycard
    if keycard.secure_channel_version != SecureChannelVersion.V1:
        pytest.skip('Secure Channel V1 only')
    other = keycard.pairing
    free_slots = keycard.select().free_pairing_slots
    own = keycard.pair(PAIRING_SECRET, constants.PairingMode.PERSISTENT)
    keycard.open_secure_channel()
    assert keycard.verify_pin(PIN)

    keycard.unpair_others()

    assert keycard.pairing == own
    assert keycard.status.pin_retry_count == 3
    assert keycard.select().free_pairing_slots == free_slots
    keycard.pairing = other
    with pytest.raises(APDUError) as excinfo:
        keycard.open_secure_channel()
    assert excinfo.value.sw == 0x6A86
    keycard.pairing = own
    keycard.open_secure_channel()


class TamperingOnce:
    """Passes APDUs on, flipping a byte of the next one's MAC or tag."""

    def __init__(self, transport):
        self.transport = transport
        self.tamper = False

    def connect(self):
        self.transport.connect()

    def disconnect(self):
        self.transport.disconnect()

    def send_apdu(self, apdu):
        if self.tamper:
            self.tamper = False
            # The MAC starts the data on 3.x; the tag ends it on 4.x.
            at = len(apdu) - 1 if apdu[1] == constants.INS_SECURED_APDU else 5
            apdu = apdu[:at] + bytes([apdu[at] ^ 1]) + apdu[at + 1:]
        return self.transport.send_apdu(apdu)


@pytest.mark.destructive
def test_a_command_the_card_cannot_verify_closes_the_channel(
        verified_keycard):
    keycard = verified_keycard
    transport = TamperingOnce(keycard.transport)
    keycard.transport = transport
    transport.tamper = True

    with pytest.raises(APDUError) as excinfo:
        keycard.status

    assert type(excinfo.value) is APDUError
    assert excinfo.value.sw == 0x6982
    assert not keycard.is_secure_channel_open
    assert not keycard.state.is_secure_channel_lost
    keycard.open_secure_channel()
    assert keycard.status.pin_retry_count == 3
    keycard.store_data(b'kept')
    assert keycard.get_data() == b'kept'


@pytest.mark.destructive
def test_verify_pin_the_card_cannot_verify_keeps_the_pin_verified(
        verified_keycard):
    keycard = verified_keycard
    transport = TamperingOnce(keycard.transport)
    keycard.transport = transport
    transport.tamper = True

    with pytest.raises(APDUError) as excinfo:
        keycard.verify_pin('000000')

    assert type(excinfo.value) is APDUError
    assert excinfo.value.sw == 0x6982
    assert keycard.is_pin_verified
    keycard.open_secure_channel()
    assert keycard.status.pin_retry_count == 3
    keycard.change_pin(PIN)
