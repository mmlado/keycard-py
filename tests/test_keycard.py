import contextlib
from typing import Optional

import pytest
from unittest.mock import MagicMock

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import (
    Prehashed,
    decode_dss_signature,
)
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PublicFormat,
)

from keycard import CardState, constants
from keycard.apdu import APDUResponse
from keycard.crypto.generate_pairing_token import generate_pairing_token
from keycard.exceptions import (
    APDUError,
    InvalidResponseError,
    InvalidStateError,
    NotInitializedError,
    NotSelectedError,
    PINBlockedError,
    PINNotVerifiedError,
    SecureChannelNotOpenError,
    UnsupportedByAppletError,
    WrongPUKError,
)
from keycard.parsing.exported_key import ExportedKey
from keycard.keycard import KeyCard
from keycard.pairing import Pairing
from keycard.secure_channel import SecureChannelV1, SecureChannelVersion
from keycard.transport import Transport

from tests.fakes import FailingOnce, tlv
from tests.identity_helpers import ident_response, make_card_identity
from tests.states import CARD_PUBLIC_KEY, application_info, open_session
from tests.v3_card import V3Card
from tests.v4_card import V4Card

PIN = '123456'
PUK = '123456789012'
PAIRING_SECRET = bytes(range(32))
SEED = bytes(range(32))


def test_keycard_init_with_transport():
    transport = MagicMock(spec=Transport)
    kc = KeyCard(transport)
    assert kc.transport == transport
    assert kc.card_public_key is None
    assert kc.session is None


class RecordingTransport:
    def __init__(self):
        self.calls = []

    def connect(self):
        self.calls.append('connect')

    def disconnect(self):
        self.calls.append('disconnect')

    def send_apdu(self, apdu):
        self.calls.append(apdu)
        raise AssertionError('no APDU expected')


def test_keycard_connects_and_disconnects_its_transport():
    transport = RecordingTransport()

    with KeyCard(transport):
        assert transport.calls == ['connect']

    assert transport.calls == ['connect', 'disconnect']


def selected_v3_keycard(card):
    keycard = KeyCard(card)
    keycard.select()
    return keycard


def v3_keycard(card):
    keycard = selected_v3_keycard(card)
    keycard.init(PIN, PUK, PAIRING_SECRET)
    keycard.select()
    keycard.pair(PAIRING_SECRET)
    keycard.open_secure_channel()
    return keycard


def verified_v3_keycard(card):
    keycard = v3_keycard(card)
    assert keycard.verify_pin(PIN)
    return keycard


class TamperingOnce(FailingOnce):
    """Flips a bit of the next response's MAC."""

    tamper = False

    def send_apdu(self, apdu: bytes) -> APDUResponse:
        response = super().send_apdu(apdu)
        if not self.tamper:
            return response
        self.tamper = False
        return APDUResponse(
            bytes([response.data[0] ^ 1]) + response.data[1:],
            response.status_word)


def block_pin(keycard):
    assert not keycard.verify_pin('000000')
    assert not keycard.verify_pin('000000')
    with pytest.raises(PINBlockedError):
        keycard.verify_pin('000000')


class Applet3:
    """Applet 3.2 on V3Card, behind a FailingOnce."""

    def __init__(self):
        self.fake = V3Card()
        self.transport = FailingOnce(self.fake)

    def open_channel(self):
        return v3_keycard(self.transport)

    def verified(self):
        return verified_v3_keycard(self.transport)

    def block_pin(self):
        self.fake.pin_tries = 0

    def refuse_unblock_pin(self, sw):
        self.fake.replies[constants.INS_UNBLOCK_PIN] = (b'', sw)

    def refuse_inside(self, ins, sw):
        self.fake.plain_6982 = False
        self.fake.replies[ins] = (b'', sw)


class Applet4:
    """Applet 4.0 on V4Card, behind a FailingOnce."""

    def __init__(self):
        self.fake = V4Card()
        self.transport = FailingOnce(self.fake)

    def open_channel(self):
        keycard = KeyCard(
            self.transport, ca_public_keys=[constants.TEST_CA_PUBLIC_KEY])
        keycard.select()
        keycard.init(PIN, PUK)
        return keycard

    def verified(self):
        keycard = self.open_channel()
        assert keycard.verify_pin(PIN)
        return keycard

    def block_pin(self):
        self.fake.pin_tries = 0

    def refuse_unblock_pin(self, sw):
        self.fake.wrong_puk_sw = sw

    def refuse_inside(self, ins, sw):
        self.fake.replies[ins] = (b'', sw)


@pytest.fixture(params=[Applet3, Applet4], ids=['v3', 'v4'])
def card(request):
    return request.param()


def test_select_sets_card_pubkey():
    card = V3Card()
    kc = KeyCard(card)

    result = kc.select()

    public_key = card.key.public_key().public_bytes(
        Encoding.X962, PublicFormat.UncompressedPoint)
    assert kc.card_public_key == public_key
    assert result.ecc_public_key == public_key


def test_select_refuses_a_card_public_key_that_is_not_a_point():
    transport = MagicMock()
    transport.send_apdu.return_value = APDUResponse(
        b'\x80\x41\x04' + bytes(64), 0x9000)
    kc = KeyCard(transport)

    with pytest.raises(InvalidResponseError, match='not a valid point'):
        kc.select()
    assert not kc.is_selected
    assert kc.card_public_key is None


@pytest.mark.parametrize('answer', [b'', b'\x80'], ids=['empty', 'bare tag'])
def test_select_refuses_a_reply_too_short_to_parse(answer):
    transport = MagicMock()
    transport.send_apdu.return_value = APDUResponse(answer, 0x9000)
    kc = KeyCard(transport)

    with pytest.raises(InvalidResponseError):
        kc.select()
    assert not kc.is_selected


def test_select_sends_the_keycard_aid():
    transport = FailingOnce(V3Card())

    KeyCard(transport).select()

    assert transport.apdus == [
        bytes.fromhex('00 A4 04 00 08 A0 00 00 08 04 00 01 01')]


@pytest.mark.parametrize('instance', [1, 2, 255])
def test_select_sends_the_aid_of_the_instance(instance):
    transport = FailingOnce(V3Card())

    KeyCard(transport).select(instance=instance)

    assert transport.apdus == [
        bytes.fromhex('00 A4 04 00 09 A0 00 00 08 04 00 01 01')
        + bytes([instance])]


@pytest.mark.parametrize('instance', [-1, 0, 256])
def test_select_refuses_an_instance_out_of_range(card, instance):
    keycard = card.open_channel()
    sent = card.transport.sent

    with pytest.raises(ValueError, match='between 1 and 255'):
        keycard.select(instance=instance)

    assert card.transport.sent == sent
    assert keycard.is_secure_channel_open


def test_select_of_another_instance_needs_its_pairing():
    keycard = v3_keycard(V3Card())
    pairing = keycard.pairing

    keycard.select()
    assert keycard.pairing == pairing
    keycard.select(instance=2)

    assert keycard.pairing is None
    with pytest.raises(InvalidStateError, match='needs a pairing'):
        keycard.open_secure_channel()


# A card without the instance can answer inside the channel that is open.
@pytest.mark.parametrize('answer,error', [
    ({'return_value': APDUResponse(bytes.fromhex('5E') * 32, 0x9000)},
     InvalidResponseError),
    ({'return_value': APDUResponse(b'', 0x6A82)}, APDUError),
    ({'side_effect': ConnectionError}, ConnectionError),
], ids=['secured', 'refused', 'failing'])
def test_select_that_fails_loses_the_channel(card, answer, error):
    keycard = card.verified()
    pairing = keycard.pairing
    keycard.transport = MagicMock(spec=Transport)
    keycard.transport.send_apdu.configure_mock(**answer)

    with pytest.raises(error):
        keycard.select(instance=2)

    assert keycard.state.is_secure_channel_lost
    keycard.transport = card.transport
    assert keycard.pairing == pairing
    keycard.open_secure_channel()
    assert keycard.verify_pin(PIN)


def test_select_refused_leaves_the_card_unselected():
    transport = MagicMock(spec=Transport)
    transport.send_apdu.return_value = APDUResponse(b'', 0x6A82)
    kc = KeyCard(transport)

    with pytest.raises(APDUError) as error:
        kc.select()

    assert error.value.sw == 0x6A82
    assert not kc.is_selected


CHALLENGE = bytes(range(32))
IDENT_APDU = bytes([0x80, 0x14, 0x00, 0x00, 0x20]) + CHALLENGE


def card_with_identity():
    identity = make_card_identity()
    card = V3Card()
    card.replies[constants.INS_IDENT] = (
        ident_response(identity.certificate, identity.sign_digest(CHALLENGE)),
        0x9000)
    return card


def test_ident_without_a_channel_is_sent_plain():
    transport = FailingOnce(card_with_identity())
    kc = selected_v3_keycard(transport)
    kc.init(PIN, PUK, PAIRING_SECRET)
    kc.select()
    sent = transport.sent

    assert kc.ident(CHALLENGE) == constants.TEST_CA_PUBLIC_KEY

    assert transport.apdus[sent:] == [IDENT_APDU]


def test_ident_with_a_channel_open_goes_through_it():
    card = card_with_identity()
    transport = FailingOnce(card)
    kc = v3_keycard(transport)
    sent = transport.sent

    assert kc.ident(CHALLENGE) == constants.TEST_CA_PUBLIC_KEY

    assert card.inner_apdus[-1] == IDENT_APDU
    assert transport.sent == sent + 1
    assert transport.apdus[-1] != IDENT_APDU


def selected_uninitialized_keycard(fake):
    transport = FailingOnce(fake)
    keycard = KeyCard(
        transport, ca_public_keys=[constants.TEST_CA_PUBLIC_KEY])
    keycard.select()
    secret = PAIRING_SECRET if isinstance(fake, V3Card) else None
    return transport, keycard, secret


@pytest.mark.parametrize('credentials,error,message', [
    ({'pin': '12345', 'puk': '1234567890123'}, ValueError, '^PIN must be'),
    ({'pin': PIN, 'puk': PUK, 'alt_pin': '12345a'}, ValueError,
     '^Alternate PIN must be 6 digits$'),
    ({'pin': b'123456', 'puk': PUK}, TypeError, '^PIN must be a string$'),
], ids=['split', 'alt_pin', 'bytes'])
@pytest.mark.parametrize('fake', [V3Card, V4Card], ids=['v3', 'v4'])
def test_init_checks_the_credentials_before_sending(
        fake, credentials, error, message):
    transport, keycard, secret = selected_uninitialized_keycard(fake())
    sent = transport.sent

    with pytest.raises(error, match=message):
        keycard.init(pairing_secret=secret, **credentials)

    assert transport.sent == sent
    assert not keycard.is_initialized
    assert not keycard.is_secure_channel_open


@pytest.mark.parametrize('fake,arguments,error,message', [
    (V3Card, {}, ValueError,
     '^Secure Channel V1 cards need a pairing secret$'),
    (V3Card, {'pairing_secret': b'x' * 33}, ValueError,
     '^Pairing secret must be 32 bytes$'),
    (V3Card, {'pairing_secret': PAIRING_SECRET, 'pin_retries': 11},
     ValueError, '^pin_retries must be between 2 and 10$'),
    (V4Card, {'pairing_secret': PAIRING_SECRET}, ValueError,
     '^Secure Channel V2 cards do not use a pairing secret$'),
    (V4Card, {'pin_retries': 7}, ValueError,
     '^pin_retries must be between 2 and 6$'),
    (V4Card, {'puk_retries': 13}, ValueError,
     '^puk_retries must be between 3 and 12$'),
], ids=['v1_no_secret', 'v1_secret_length', 'v1_pin_retries', 'v2_secret',
        'v2_pin_retries', 'v2_puk_retries'])
def test_init_checks_its_arguments_before_sending(
        fake, arguments, error, message):
    transport, keycard, _ = selected_uninitialized_keycard(fake())
    sent = transport.sent

    with pytest.raises(error, match=message):
        keycard.init(PIN, PUK, **arguments)

    assert transport.sent == sent
    assert not keycard.is_initialized
    assert not keycard.is_secure_channel_open


@pytest.mark.parametrize('info,error,message', [
    (None, NotSelectedError, '^Card Selection must be satisfied.$'),
    (application_info((3, 2), initialized=False, ecc_public_key=None),
     NotSelectedError, '^Card not selected or missing public key$'),
], ids=['not_selected', 'v1_no_card_key'])
def test_init_without_the_card_state_sends_nothing(info, error, message):
    keycard = KeyCard(RecordingTransport())
    if info is not None:
        keycard.state.selected(info)

    with pytest.raises(error, match=message):
        keycard.init(PIN, PUK, PAIRING_SECRET)

    assert keycard.transport.calls == []
    assert not keycard.is_initialized


def test_init_on_v1_sends_init_plain():
    card = V3Card()
    transport, keycard, secret = selected_uninitialized_keycard(card)
    sent = transport.sent

    keycard.init(PIN, PUK, secret)

    assert transport.sent == sent + 1
    assert transport.apdus[-1][:4] == bytes([0x80, 0xFE, 0x00, 0x00])
    assert transport.apdus[-1][4] == len(transport.apdus[-1]) - 5
    assert card.pin == PIN.encode() and card.puk == PUK.encode()
    assert card.pairing_secret == PAIRING_SECRET
    assert keycard.is_initialized
    assert not keycard.is_secure_channel_open


def test_init_on_v1_refused_raises_the_status_word():
    card = V3Card()
    _, keycard, _ = selected_uninitialized_keycard(card)
    # The card refuses INIT once another client has initialized it.
    other = KeyCard(card)
    other.select()
    other.init(PIN, PUK, PAIRING_SECRET)

    with pytest.raises(APDUError) as error:
        keycard.init(PIN, PUK, PAIRING_SECRET)

    assert error.value.sw == 0x6D00
    assert not keycard.is_initialized


def test_init_on_v2_opens_the_channel_then_sends_init_through_it():
    card = V4Card()
    transport, keycard, _ = selected_uninitialized_keycard(card)
    sent = transport.sent

    keycard.init(PIN, PUK)

    assert [apdu[:2] for apdu in transport.apdus[sent:]] == [
        bytes([0x80, constants.INS_OPEN_SECURE_CHANNEL]),
        bytes([0x80, constants.INS_SECURED_APDU]),
    ]
    assert card.inner_apdus == [
        bytes([0x80, 0xFE, 0x00, 0x00, 18]) + PIN.encode() + PUK.encode()]
    assert keycard.is_initialized
    assert keycard.is_secure_channel_open


def test_init_on_v2_uses_the_channel_already_open():
    card = V4Card()
    transport, keycard, _ = selected_uninitialized_keycard(card)
    keycard.open_secure_channel()
    session = keycard.session
    sent = transport.sent

    keycard.init(PIN, PUK, pin_retries=6)

    assert [apdu[:2] for apdu in transport.apdus[sent:]] == [
        bytes([0x80, constants.INS_SECURED_APDU])]
    assert card.inner_apdus == [
        bytes([0x80, 0xFE, 0x00, 0x00, 20]) + PIN.encode() + PUK.encode()
        + b'\x06\x05']
    assert keycard.session is session
    assert keycard.is_initialized


def test_open_secure_channel_stores_session():
    kc = selected_v3_keycard(V3Card())
    kc.init(PIN, PUK, PAIRING_SECRET)
    kc.select()
    kc.pair(PAIRING_SECRET)

    kc.open_secure_channel()

    assert isinstance(kc.session, SecureChannelV1)
    assert kc.session.is_open


@pytest.mark.parametrize('info,pairing,error,message', [
    (None, Pairing(0, bytes(32)), NotSelectedError,
     '^Card Selection must be satisfied.$'),
    (application_info((3, 2), initialized=False), Pairing(0, bytes(32)),
     NotInitializedError, '^Card Initialization must be satisfied.$'),
    (application_info((3, 2)), None, InvalidStateError,
     r'^Secure Channel V1 needs a pairing: call pair\(\) or set pairing$'),
    (application_info((3, 2), ecc_public_key=None), Pairing(0, bytes(32)),
     NotSelectedError, '^Card not selected or missing public key$'),
    (application_info((4, 0)), None, InvalidResponseError,
     '^Card did not report an Identity Certificate$'),
], ids=['not_selected', 'v1_not_initialized', 'v1_no_pairing',
        'v1_no_card_key', 'v2_no_certificate'])
def test_open_secure_channel_refused_sends_nothing_and_ends_the_session(
        info, pairing, error, message):
    keycard = KeyCard(RecordingTransport())
    if info is not None:
        keycard.state.selected(info)
    keycard.state.paired(pairing)
    keycard.state.channel_opened(open_session())

    with pytest.raises(error, match=message):
        keycard.open_secure_channel()

    assert keycard.session is None
    assert keycard.state.is_secure_channel_lost
    assert keycard.transport.calls == []


def test_transport_error_while_opening_ends_the_session_that_was_open(card):
    keycard = card.open_channel()
    sent = card.transport.sent
    card.transport.error = ConnectionError('reader gone')

    with pytest.raises(ConnectionError, match='reader gone'):
        keycard.open_secure_channel()

    assert keycard.session is None
    assert not keycard.is_secure_channel_open
    assert card.transport.sent == sent


class CorruptingOnce:
    """A transport that flips one bit of the next command's MAC."""

    def __init__(self, card):
        self.card = card
        self.corrupt = False
        self.responses = []

    def connect(self):
        self.card.connect()

    def disconnect(self):
        self.card.disconnect()

    def send_apdu(self, apdu):
        if self.corrupt:
            self.corrupt = False
            apdu = apdu[:5] + bytes([apdu[5] ^ 0x01]) + apdu[6:]
        response = self.card.send_apdu(apdu)
        self.responses.append(response)
        return response


def test_v1_flow_by_bytes():
    card = V3Card()
    keycard = KeyCard(card)

    keycard.select()
    assert keycard.is_selected
    assert not keycard.is_initialized
    assert keycard.secure_channel_version == SecureChannelVersion.V1
    key_before_init = keycard.card_public_key

    keycard.init(PIN, PUK, PAIRING_SECRET)
    assert keycard.is_initialized

    keycard.select()
    assert keycard.is_initialized
    assert keycard.version == (3, 2)
    assert keycard.card_public_key != key_before_init

    pairing = keycard.pair(PAIRING_SECRET)
    assert pairing.slot == 0
    assert keycard.pairing == pairing
    assert not keycard.is_secure_channel_open

    keycard.open_secure_channel()
    assert keycard.is_secure_channel_open
    assert not keycard.is_pin_verified

    assert keycard.verify_pin(PIN)
    assert keycard.is_pin_verified
    assert card.inner_apdus[-1] == b'\x80\x20\x00\x00\x06' + PIN.encode()


def test_instruction_the_card_rejects_is_answered_under_the_previous_iv():
    card = V3Card()
    keycard = v3_keycard(card)
    decrypted = len(card.inner_apdus)

    with pytest.raises(APDUError) as error:
        keycard.get_challenge(16)

    assert error.value.sw == 0x6D00
    assert len(card.inner_apdus) == decrypted
    assert keycard.verify_pin(PIN)


def test_bad_command_mac_is_answered_with_a_plain_6982():
    transport = CorruptingOnce(V3Card())
    keycard = v3_keycard(transport)
    transport.corrupt = True

    with pytest.raises(APDUError) as error:
        keycard.verify_pin(PIN)

    assert error.value.sw == 0x6982
    assert transport.responses[-1] == APDUResponse(b'', 0x6982)
    answered = len(transport.responses)
    with pytest.raises(
            SecureChannelNotOpenError,
            match='Secure Channel must be satisfied'):
        keycard.verify_pin(PIN)
    assert len(transport.responses) == answered


def test_keycard_has_no_mutually_authenticate():
    assert not hasattr(KeyCard, 'mutually_authenticate')


def test_pair_stores_and_returns_pairing():
    kc = selected_v3_keycard(V3Card())
    kc.init(PIN, PUK, PAIRING_SECRET)
    kc.select()

    result = kc.pair(PAIRING_SECRET)

    assert kc.pairing == result
    slot, key = result
    assert slot == 0
    assert len(key) == 32


def test_unpair_clears_own_pairing():
    card = V3Card()
    kc = verified_v3_keycard(card)
    pairing = kc.pairing
    assert pairing is not None

    kc.unpair(pairing.slot + 1)
    assert card.inner_apdus[-1] == bytes([0x80, 0x13, pairing.slot + 1, 0, 0])
    assert kc.pairing == pairing
    kc.unpair(pairing.slot)

    assert kc.pairing is None


def test_unpair_refused_keeps_the_pairing():
    card = V3Card()
    kc = verified_v3_keycard(card)
    pairing = kc.pairing
    card.replies[constants.INS_UNPAIR] = (b'', 0x6A84)

    with pytest.raises(APDUError) as error:
        kc.unpair(pairing.slot)

    assert error.value.sw == 0x6A84
    assert kc.pairing == pairing


def paired_clients(card, count):
    """Clients of one card, each with its own pairing."""
    clients = [v3_keycard(card)]
    for _ in range(count - 1):
        client = KeyCard(card)
        client.select()
        client.pair(PAIRING_SECRET)
        clients.append(client)
    return clients


def open_and_verify(keycard):
    keycard.select()
    keycard.open_secure_channel()
    assert keycard.verify_pin(PIN)


def unpaired_slots(card):
    return [apdu[2] for apdu in card.inner_apdus if apdu[1] == 0x13]


def test_unpair_others_keeps_only_the_own_pairing():
    card = V3Card()
    first, own, last = paired_clients(card, 3)
    pairing = own.pairing
    open_and_verify(own)

    own.unpair_others()

    assert list(card.pairings) == [pairing.slot]
    assert own.pairing == pairing
    assert own.verify_pin(PIN)
    for other in (first, last):
        other.select()
        with pytest.raises(APDUError) as error:
            other.open_secure_channel()
        assert error.value.sw == 0x6A86
    open_and_verify(own)


@pytest.mark.parametrize('slots', [5, 10, 100])
@pytest.mark.parametrize('own_slot', [0, 1, 4])
def test_unpair_others_tries_every_slot_the_card_has(slots, own_slot):
    card = V3Card()
    card.pairing_slots = slots
    keycard = paired_clients(card, own_slot + 1)[-1]
    assert keycard.pairing.slot == own_slot
    card.pairings[slots - 1] = card.pairings[own_slot]
    open_and_verify(keycard)

    keycard.unpair_others()

    assert unpaired_slots(card) == [
        slot for slot in range(slots + 1) if slot != own_slot]
    assert list(card.pairings) == [own_slot]


def test_unpair_others_without_an_own_pairing_frees_every_slot():
    card = V3Card()
    keycard = paired_clients(card, 2)[-1]
    open_and_verify(keycard)
    keycard.unpair(keycard.pairing.slot)
    assert keycard.pairing is None

    keycard.unpair_others()

    assert card.pairings == {}


def test_unpair_others_keeps_the_ephemeral_slot():
    card = V3Card()
    keycard = v3_keycard(card)
    keycard.select()
    keycard.pair(PAIRING_SECRET, constants.PairingMode.EPHEMERAL)
    keycard.open_secure_channel()
    assert keycard.verify_pin(PIN)

    keycard.unpair_others()

    assert list(card.pairings) == [0xFF]
    assert 0xFF not in unpaired_slots(card)
    assert keycard.pairing.slot == 0xFF


@pytest.mark.parametrize('sw', [0x6985, 0x6F00])
def test_unpair_others_raises_for_another_status_word(sw):
    card = V3Card()
    keycard = verified_v3_keycard(card)
    pairing = keycard.pairing
    card.replies[constants.INS_UNPAIR] = (b'', sw)

    with pytest.raises(APDUError) as error:
        keycard.unpair_others()

    assert error.value.sw == sw
    assert len(unpaired_slots(card)) == 1
    assert keycard.pairing == pairing


def test_unpair_others_needs_a_verified_pin_before_sending():
    transport = FailingOnce(V3Card())
    keycard = v3_keycard(transport)
    sent = transport.sent

    with pytest.raises(PINNotVerifiedError):
        keycard.unpair_others()

    assert transport.sent == sent


def close_the_channel(transport, keycard, how):
    if how == 'select':
        keycard.select()
        return
    if how == 'failing':
        transport.error = ConnectionError('reader gone')
        expected = ConnectionError
    else:
        transport.tamper = True
        expected = InvalidResponseError
    with pytest.raises(expected):
        keycard.status


@pytest.mark.parametrize('call', [
    lambda kc: kc.unpair(0),
    lambda kc: kc.unpair_others(),
], ids=['unpair', 'unpair_others'])
@pytest.mark.parametrize('how', ['failing', 'tampered', 'select'])
def test_unpairing_needs_an_open_channel_before_sending(how, call):
    transport = TamperingOnce(V3Card())
    kc = verified_v3_keycard(transport)
    pairing = kc.pairing
    close_the_channel(transport, kc, how)
    sent = transport.sent

    with pytest.raises(
            SecureChannelNotOpenError,
            match='Secure Channel must be satisfied'):
        call(kc)

    assert transport.sent == sent
    assert kc.pairing == pairing


LOST = (
    '^Secure channel lost: select the applet or open the secure channel '
    'again first$')
PLAIN_CALLS = [
    lambda kc: kc.get_data(),
    lambda kc: kc.get_challenge(32),
    lambda kc: kc.sign_pinless(DIGEST),
    lambda kc: kc.ident(CHALLENGE),
]
PLAIN_IDS = ['get_data', 'get_challenge', 'sign_pinless', 'ident']


def plain_card():
    """A V3Card answering the commands sent plain without a channel."""
    card = card_with_identity()
    card.replies[constants.INS_GET_DATA] = (b'data', 0x9000)
    card.replies[constants.INS_GET_CHALLENGE] = (bytes(32), 0x9000)
    card.replies[constants.INS_SIGN] = (SIGNATURE, 0x9000)
    return card


class SpoilingOnce(FailingOnce):
    """Loses or tampers with the reply to the next command of an INS."""

    ins: Optional[int] = None
    lose = True

    def send_apdu(self, apdu: bytes) -> APDUResponse:
        response = super().send_apdu(apdu)
        if apdu[1] != self.ins:
            return response
        self.ins = None
        if self.lose:
            raise ConnectionError('reply lost')
        return APDUResponse(
            bytes([response.data[0] ^ 1]) + response.data[1:],
            response.status_word)


def lose_the_channel_opening(transport, keycard, lose):
    keycard.select()
    transport.ins = constants.INS_MUTUALLY_AUTHENTICATE
    transport.lose = lose
    with pytest.raises((ConnectionError, InvalidResponseError)):
        keycard.open_secure_channel()


@pytest.mark.parametrize('how', ['failing', 'tampered'])
@pytest.mark.parametrize('call', PLAIN_CALLS, ids=PLAIN_IDS)
def test_plain_command_refuses_a_lost_channel_without_sending(call, how):
    transport = TamperingOnce(plain_card())
    kc = verified_v3_keycard(transport)
    close_the_channel(transport, kc, how)
    assert kc.state.is_secure_channel_lost
    sent = transport.sent

    with pytest.raises(InvalidStateError, match=LOST) as error:
        call(kc)

    assert type(error.value) is InvalidStateError
    assert transport.sent == sent


@pytest.mark.parametrize('how', ['failing', 'tampered'])
def test_sign_pinless_refuses_a_lost_channel_before_its_digest(how):
    transport = TamperingOnce(plain_card())
    kc = verified_v3_keycard(transport)
    close_the_channel(transport, kc, how)
    sent = transport.sent

    with pytest.raises(InvalidStateError, match=LOST):
        kc.sign_pinless(DIGEST[:31])

    assert transport.sent == sent


@pytest.mark.parametrize('lose', [True, False], ids=['lost', 'tampered'])
@pytest.mark.parametrize('call', PLAIN_CALLS, ids=PLAIN_IDS)
def test_open_failing_after_the_card_opened_loses_the_channel(call, lose):
    transport = SpoilingOnce(plain_card())
    kc = verified_v3_keycard(transport)
    lose_the_channel_opening(transport, kc, lose)
    assert kc.state.is_secure_channel_lost
    sent = transport.sent

    with pytest.raises(InvalidStateError, match=LOST):
        call(kc)

    assert transport.sent == sent


def test_open_losing_its_first_reply_loses_the_channel():
    transport = SpoilingOnce(plain_card())
    kc = verified_v3_keycard(transport)
    kc.select()
    transport.ins = constants.INS_OPEN_SECURE_CHANNEL

    with pytest.raises(ConnectionError):
        kc.open_secure_channel()

    assert kc.state.is_secure_channel_lost


@pytest.mark.parametrize('call', PLAIN_CALLS, ids=PLAIN_IDS)
def test_select_ends_a_lost_channel(call):
    card = plain_card()
    transport = TamperingOnce(card)
    kc = verified_v3_keycard(transport)
    close_the_channel(transport, kc, 'failing')
    before = len(card.inner_apdus)

    kc.select()
    call(kc)

    assert not kc.state.is_secure_channel_lost
    assert len(card.inner_apdus) == before


@pytest.mark.parametrize('call', PLAIN_CALLS, ids=PLAIN_IDS)
def test_opening_the_channel_again_ends_a_lost_channel(call):
    card = plain_card()
    transport = TamperingOnce(card)
    kc = verified_v3_keycard(transport)
    close_the_channel(transport, kc, 'tampered')

    kc.open_secure_channel()
    before = len(card.inner_apdus)
    call(kc)

    assert not kc.state.is_secure_channel_lost
    assert len(card.inner_apdus) == before + 1


@pytest.mark.parametrize('call', PLAIN_CALLS, ids=PLAIN_IDS)
def test_a_command_with_a_bad_mac_closes_the_channel_on_both_sides(call):
    card = plain_card()
    transport = CorruptingOnce(card)
    kc = verified_v3_keycard(transport)
    session = kc.session
    transport.corrupt = True

    with pytest.raises(APDUError) as error:
        kc.get_key_path

    assert type(error.value) is APDUError
    assert error.value.sw == 0x6982
    assert not session.is_open
    assert not kc.is_secure_channel_open
    assert not kc.state.is_secure_channel_lost
    assert kc.is_pin_verified
    before = len(card.inner_apdus)
    call(kc)
    assert len(card.inner_apdus) == before
    kc.open_secure_channel()
    assert kc.get_key_path == 'm'


def test_a_6982_inside_the_channel_keeps_it_open(card):
    keycard = card.verified()
    card.refuse_inside(constants.INS_GET_STATUS, 0x6982)

    with pytest.raises(APDUError) as error:
        keycard.status

    assert error.value.sw == 0x6982
    assert keycard.is_secure_channel_open
    assert not keycard.state.is_secure_channel_lost
    before = len(card.fake.inner_apdus)
    assert keycard.verify_pin(PIN)
    assert len(card.fake.inner_apdus) == before + 1


def test_another_plain_status_word_is_handled_as_before(card):
    keycard = card.verified()
    KeyCard(card.fake).select()

    with pytest.raises(APDUError) as error:
        keycard.status

    assert error.value.sw == 0x6985
    if keycard.secure_channel_version == SecureChannelVersion.V1:
        assert keycard.is_secure_channel_open
        assert not keycard.state.is_secure_channel_lost
    else:
        assert not keycard.is_secure_channel_open
        assert keycard.state.is_secure_channel_lost


@pytest.mark.parametrize('call', [
    lambda kc: kc.verify_pin(PIN),
    lambda kc: kc.unblock_pin(PUK, PIN),
], ids=['verify_pin', 'unblock_pin'])
def test_a_pin_command_with_a_bad_mac_keeps_the_pin_verified(call):
    transport = CorruptingOnce(V3Card())
    kc = verified_v3_keycard(transport)
    transport.corrupt = True

    with pytest.raises(APDUError) as error:
        call(kc)

    assert type(error.value) is APDUError
    assert error.value.sw == 0x6982
    assert not kc.is_secure_channel_open
    assert not kc.state.is_secure_channel_lost
    assert kc.is_pin_verified


@pytest.mark.parametrize('lose', [True, False], ids=['lost', 'tampered'])
def test_pair_after_a_failed_open_needs_a_select(lose):
    transport = SpoilingOnce(plain_card())
    kc = verified_v3_keycard(transport)
    pairing = kc.pairing
    lose_the_channel_opening(transport, kc, lose)
    sent = transport.sent

    with pytest.raises(InvalidStateError, match='close'):
        kc.pair(PAIRING_SECRET)

    assert transport.sent == sent
    kc.select()
    assert kc.pair(PAIRING_SECRET).slot == (pairing.slot + 1)


def test_open_the_card_refuses_loses_no_channel():
    transport = FailingOnce(plain_card())
    kc = verified_v3_keycard(transport)
    kc.select()
    kc.pairing = Pairing(kc.pairing.slot, bytes(32))

    with pytest.raises(APDUError) as error:
        kc.open_secure_channel()

    assert error.value.sw == 0x6982
    assert not kc.state.is_secure_channel_lost
    assert kc.get_data() == b'data'
    assert kc.pair(PAIRING_SECRET)


def test_open_without_a_pairing_loses_no_channel():
    transport = FailingOnce(V3Card())
    kc = selected_v3_keycard(transport)
    kc.init(PIN, PUK, PAIRING_SECRET)
    kc.select()

    with pytest.raises(InvalidStateError, match='needs a pairing'):
        kc.open_secure_channel()

    assert not kc.state.is_secure_channel_lost
    kc.pair(PAIRING_SECRET)
    kc.open_secure_channel()
    assert kc.is_secure_channel_open


def test_verify_pin_sends_the_pin_as_bytes():
    card = V3Card()
    kc = v3_keycard(card)

    assert kc.verify_pin(PIN) is True

    assert card.inner_apdus[-1] == bytes.fromhex('8020000006') + b'123456'
    assert kc.is_pin_verified


def test_verify_pin_rejected_leaves_pin_unverified():
    kc = v3_keycard(V3Card())

    assert kc.verify_pin('000000') is False

    assert not kc.is_pin_verified
    assert kc.pin_tries_left == 2


def test_verify_pin_rejected_clears_previous_verification():
    kc = verified_v3_keycard(V3Card())

    kc.verify_pin('000000')

    assert not kc.is_pin_verified


def test_verify_pin_blocked_leaves_pin_unverified():
    card = V3Card()
    kc = verified_v3_keycard(card)
    # Wrong PINs would end the verification this test starts from.
    card.pin_tries = 0

    with pytest.raises(PINBlockedError):
        kc.verify_pin(PIN)

    assert not kc.is_pin_verified


def test_verify_pin_refused_otherwise_leaves_pin_unverified():
    card = Applet4()
    kc = card.verified()
    card.fake.replies[constants.INS_VERIFY_PIN] = (b'', 0x6F00)

    with pytest.raises(APDUError) as error:
        kc.verify_pin(PIN)

    assert type(error.value) is APDUError
    assert error.value.sw == 0x6F00
    assert not kc.is_pin_verified


@pytest.mark.parametrize('pin,error,message', [
    ('12345', ValueError, 'PIN must be 6 digits'),
    ('12345a', ValueError, 'PIN must be 6 digits'),
    (b'123456', TypeError, 'PIN must be a string'),
], ids=['length', 'letter', 'bytes'])
def test_verify_pin_refuses_a_malformed_pin_without_sending(
        card, pin, error, message):
    keycard = card.verified()
    sent = card.transport.sent

    with pytest.raises(error, match=message):
        keycard.verify_pin(pin)

    assert card.transport.sent == sent
    assert keycard.is_pin_verified


def test_verify_pin_refuses_a_malformed_pin_leaving_the_tries_left():
    transport = FailingOnce(V3Card())
    kc = v3_keycard(transport)
    kc.verify_pin('000000')
    sent = transport.sent

    with pytest.raises(ValueError, match='PIN must be 6 digits'):
        kc.verify_pin('12345')

    assert transport.sent == sent
    assert kc.pin_tries_left == 2


@pytest.mark.parametrize('how', ['failing', 'tampered'])
def test_verify_pin_after_the_channel_closed_keeps_verification(how):
    transport = TamperingOnce(V3Card())
    kc = verified_v3_keycard(transport)
    close_the_channel(transport, kc, how)
    sent = transport.sent

    with pytest.raises(
            SecureChannelNotOpenError,
            match='Secure Channel must be satisfied'):
        kc.verify_pin(PIN)

    assert transport.sent == sent
    assert kc.is_pin_verified


def test_verify_pin_after_a_plain_6982_keeps_verification():
    card = V3Card()
    transport = CorruptingOnce(card)
    kc = verified_v3_keycard(transport)
    transport.corrupt = True
    with pytest.raises(APDUError):
        kc.get_key_path
    answered = len(transport.responses)

    with pytest.raises(
            SecureChannelNotOpenError,
            match='Secure Channel must be satisfied'):
        kc.verify_pin(PIN)

    assert len(transport.responses) == answered
    assert kc.is_pin_verified
    kc.open_secure_channel()
    kc.remove_key()
    assert card.inner_apdus[-1][1] == constants.INS_REMOVE_KEY


def test_verify_pin_checks_the_channel_before_the_pin():
    transport = TamperingOnce(V3Card())
    kc = verified_v3_keycard(transport)
    close_the_channel(transport, kc, 'failing')
    sent = transport.sent

    with pytest.raises(
            SecureChannelNotOpenError,
            match='Secure Channel must be satisfied'):
        kc.verify_pin(b'123456')

    assert transport.sent == sent
    assert kc.is_pin_verified


def test_verify_pin_failing_while_sending_clears_verification(card):
    keycard = card.verified()
    card.transport.error = ConnectionError('reader gone')

    with pytest.raises(ConnectionError):
        keycard.verify_pin(PIN)

    assert not keycard.is_pin_verified


def test_verify_pin_with_a_tampered_reply_clears_verification():
    transport = TamperingOnce(V3Card())
    kc = verified_v3_keycard(transport)
    transport.tamper = True

    with pytest.raises(InvalidResponseError):
        kc.verify_pin(PIN)

    assert not kc.is_pin_verified


@pytest.mark.parametrize('call,inner', [
    (
        lambda kc: kc.change_pin('654321'),
        bytes.fromhex('8021000006') + b'654321',
    ),
    (
        lambda kc: kc.change_puk(PUK),
        bytes.fromhex('802101000C') + PUK.encode(),
    ),
    (
        lambda kc: kc.change_pairing_secret('secret'),
        bytes.fromhex('8021020020') + generate_pairing_token('secret'),
    ),
], ids=['change_pin', 'change_puk', 'change_pairing_secret'])
def test_change_secret_sends_the_new_secret(call, inner):
    card = V3Card()
    kc = verified_v3_keycard(card)

    call(kc)

    assert card.inner_apdus[-1] == inner


def test_change_pin_refused_raises_the_status_word():
    card = V3Card()
    kc = verified_v3_keycard(card)
    card.replies[constants.INS_CHANGE_SECRET] = (b'', 0x6A80)

    with pytest.raises(APDUError) as error:
        kc.change_pin('654321')

    assert error.value.sw == 0x6A80


def test_change_pin_needs_a_verified_pin_before_sending():
    transport = FailingOnce(V3Card())
    kc = v3_keycard(transport)
    sent = transport.sent

    with pytest.raises(PINNotVerifiedError):
        kc.change_pin('654321')

    assert transport.sent == sent


@pytest.mark.parametrize('call,error,message', [
    (lambda kc: kc.change_pin('12345'), ValueError, 'PIN must be 6 digits'),
    (lambda kc: kc.change_pin('12345a'), ValueError, 'PIN must be 6 digits'),
    (lambda kc: kc.change_pin(b'123456'), TypeError, 'PIN must be a string'),
    (
        lambda kc: kc.change_puk('12345678901a'),
        ValueError, 'PUK must be 12 digits',
    ),
    (
        lambda kc: kc.change_puk(PUK.encode()),
        TypeError, 'PUK must be a string',
    ),
], ids=['pin-length', 'pin-letter', 'pin-bytes', 'puk-letter', 'puk-bytes'])
def test_change_secret_checks_the_new_secret_before_sending(
        call, error, message):
    transport = FailingOnce(V3Card())
    kc = verified_v3_keycard(transport)
    sent = transport.sent

    with pytest.raises(error, match=message):
        call(kc)

    assert transport.sent == sent


@pytest.mark.parametrize('call', [
    lambda kc: kc.change_pin('654321'),
    lambda kc: kc.change_puk(PUK),
    lambda kc: kc.change_pairing_secret(PAIRING_SECRET),
], ids=['change_pin', 'change_puk', 'change_pairing_secret'])
@pytest.mark.parametrize('how', ['failing', 'tampered', 'select'])
def test_change_secret_needs_an_open_channel_before_sending(call, how):
    transport = TamperingOnce(V3Card())
    kc = verified_v3_keycard(transport)
    close_the_channel(transport, kc, how)
    sent = transport.sent

    with pytest.raises(
            SecureChannelNotOpenError,
            match='Secure Channel must be satisfied'):
        call(kc)

    assert transport.sent == sent


@pytest.mark.parametrize('call', [
    lambda kc: kc.change_pin('12345'),
    lambda kc: kc.change_puk('1234567890'),
    lambda kc: kc.change_pairing_secret(bytes(31)),
], ids=['change_pin', 'change_puk', 'change_pairing_secret'])
def test_change_secret_checks_the_channel_before_the_new_secret(call):
    transport = TamperingOnce(V3Card())
    kc = verified_v3_keycard(transport)
    close_the_channel(transport, kc, 'failing')
    sent = transport.sent

    with pytest.raises(
            SecureChannelNotOpenError,
            match='Secure Channel must be satisfied'):
        call(kc)

    assert transport.sent == sent


def test_transport_error_closes_the_channel(card):
    keycard = card.open_channel()
    card.transport.error = ConnectionError('reader gone')

    with pytest.raises(ConnectionError, match='reader gone'):
        keycard.status

    assert not keycard.is_secure_channel_open
    sent = card.transport.sent
    with pytest.raises(SecureChannelNotOpenError):
        keycard.status
    assert card.transport.sent == sent


def test_send_secure_apdu_requires_open_channel():
    transport = FailingOnce(V3Card())
    kc = KeyCard(transport)

    with pytest.raises(SecureChannelNotOpenError, match='not established'):
        kc.send_secure_apdu(0xA4, 0x00, 0x00, b'data')

    assert transport.sent == 0


def test_send_secure_apdu_requires_a_channel_that_is_open():
    transport = FailingOnce(V3Card())
    kc = v3_keycard(transport)
    transport.error = ConnectionError('reader gone')
    with pytest.raises(ConnectionError):
        kc.status
    sent = transport.sent

    with pytest.raises(SecureChannelNotOpenError, match='not established'):
        kc.send_secure_apdu(0xA4, 0x00, 0x00, b'data')

    assert kc.session is not None
    assert transport.sent == sent


def test_status_after_the_channel_closed_raises():
    transport = FailingOnce(V3Card())
    kc = verified_v3_keycard(transport)
    transport.error = ConnectionError('reader gone')
    with pytest.raises(ConnectionError):
        kc.get_data()
    sent = transport.sent

    with pytest.raises(SecureChannelNotOpenError, match='Secure Channel'):
        kc.status

    assert transport.sent == sent


def test_status_reads_the_application_status():
    card = V3Card()
    kc = v3_keycard(card)
    card.replies[constants.INS_GET_STATUS] = (
        bytes.fromhex('A309020103020102010101'), 0x9000)

    status = kc.status

    assert card.inner_apdus[-1] == bytes([0x80, 0xF2, 0x00, 0x00, 0x00])
    assert (status.pin_retry_count, status.puk_retry_count) == (3, 2)
    assert status.has_master_key is True


@pytest.mark.parametrize('components,path', [
    ([], 'm'),
    ([0x8000002C, 0x8000003C, 0x80000000, 0, 0], "m/44'/60'/0'/0/0"),
])
def test_get_key_path_reads_the_path(components, path):
    card = V3Card()
    kc = verified_v3_keycard(card)
    card.replies[constants.INS_GET_STATUS] = (
        b''.join(i.to_bytes(4, 'big') for i in components), 0x9000)

    assert kc.get_key_path == path

    assert card.inner_apdus[-1] == bytes([0x80, 0xF2, 0x01, 0x00, 0x00])


def test_get_key_path_refuses_a_partial_component():
    card = V3Card()
    kc = verified_v3_keycard(card)
    card.replies[constants.INS_GET_STATUS] = (bytes(5), 0x9000)

    with pytest.raises(InvalidResponseError, match='5 bytes'):
        kc.get_key_path


@pytest.mark.parametrize('length', [1, 255])
def test_get_challenge_without_a_channel_is_sent_plain_on_v1(length):
    transport = FailingOnce(V3Card())
    kc = selected_v3_keycard(transport)
    sent = transport.sent

    with pytest.raises(APDUError) as error:
        kc.get_challenge(length)

    assert transport.apdus[sent:] == [bytes([0x80, 0x84, length, 0x00, 0x00])]
    assert error.value.sw == 0x6D00


@pytest.mark.parametrize('length', [1, 255])
def test_get_challenge_without_a_channel_returns_the_reply_on_v1(length):
    card = V3Card()
    card.replies[constants.INS_GET_CHALLENGE] = (bytes(range(length)), 0x9000)
    kc = v3_keycard(card)
    kc.select()

    assert kc.get_challenge(length) == bytes(range(length))


@pytest.mark.parametrize('channel', [True, False], ids=['secure', 'plain'])
def test_get_challenge_refuses_a_reply_of_another_length_on_v1(channel):
    card = V3Card()
    card.replies[constants.INS_GET_CHALLENGE] = (bytes(31), 0x9000)
    kc = v3_keycard(card)
    if not channel:
        kc.select()

    with pytest.raises(InvalidResponseError, match='Expected'):
        kc.get_challenge(32)


def test_get_challenge_goes_through_the_v1_channel():
    card = V3Card()
    card.replies[constants.INS_GET_CHALLENGE] = (bytes(range(16)), 0x9000)
    kc = v3_keycard(card)

    assert kc.get_challenge(16) == bytes(range(16))

    assert card.inner_apdus[-1] == bytes([0x80, 0x84, 16, 0x00, 0x00])


@pytest.mark.parametrize('name', ['status', 'get_key_path'])
def test_status_requires_open_channel(name):
    transport = FailingOnce(V3Card())
    kc = KeyCard(transport)

    with pytest.raises(SecureChannelNotOpenError):
        getattr(kc, name)

    assert transport.sent == 0


def reject_pin_and_puk(keycard):
    block_pin(keycard)
    with pytest.raises(WrongPUKError):
        keycard.unblock_pin('000000000000', '654321')
    assert (keycard.pin_tries_left, keycard.puk_tries_left) == (0, 4)


def test_select_forgets_the_tries_left():
    kc = v3_keycard(V3Card())
    reject_pin_and_puk(kc)

    kc.select()

    assert (kc.pin_tries_left, kc.puk_tries_left) == (None, None)


def test_factory_reset_forgets_the_tries_left():
    kc = v3_keycard(V3Card())
    reject_pin_and_puk(kc)

    kc.factory_reset()

    assert (kc.pin_tries_left, kc.puk_tries_left) == (None, None)


def test_factory_reset_drops_the_pairing():
    kc = v3_keycard(V3Card())
    assert kc.pairing is not None

    kc.factory_reset()

    assert kc.pairing is None


def test_factory_reset_refused_keeps_the_pairing():
    # 3.2 refuses FACTORY RESET before INIT.
    kc = selected_v3_keycard(V3Card())
    kc.pairing = Pairing(0, bytes(32))

    with pytest.raises(APDUError):
        kc.factory_reset()

    assert kc.pairing == Pairing(0, bytes(32))


def test_is_lee_mode_is_read_only():
    kc = KeyCard(MagicMock())

    with pytest.raises(AttributeError):
        kc.is_lee_mode = True


def _card_with_version(major, minor):
    kc = KeyCard(MagicMock())
    kc.state.selected(application_info((major, minor)))
    return kc


def test_secure_channel_version_before_select():
    assert KeyCard(MagicMock()).secure_channel_version is None


@pytest.mark.parametrize('version,expected', [
    ((3, 2), SecureChannelVersion.V1),
    ((4, 0), SecureChannelVersion.V2),
])
def test_secure_channel_version(version, expected):
    assert _card_with_version(*version).secure_channel_version == expected


@pytest.mark.parametrize('method,args', [
    ('unpair', (1,)),
])
def test_pairing_operations_reach_only_a_v1_card(card, method, args):
    keycard = card.verified()
    sent = card.transport.sent

    if keycard.secure_channel_version == SecureChannelVersion.V1:
        # Only the card refuses these on an open channel.
        with contextlib.suppress(APDUError, InvalidResponseError):
            getattr(keycard, method)(*args)
        assert card.transport.sent > sent
    else:
        with pytest.raises(
                UnsupportedByAppletError, match='Secure Channel V1'):
            getattr(keycard, method)(*args)
        assert card.transport.sent == sent
        assert keycard.is_secure_channel_open


def test_pair_with_a_channel_open_raises_without_sending():
    applet = Applet3()
    keycard = applet.open_channel()
    sent = applet.transport.sent

    with pytest.raises(InvalidStateError, match='close'):
        keycard.pair(PAIRING_SECRET)

    assert applet.transport.sent == sent
    assert keycard.is_secure_channel_open


def test_pair_after_a_transport_error_needs_a_select():
    applet = Applet3()
    keycard = applet.open_channel()
    pairing = keycard.pairing
    applet.transport.error = ConnectionError('reader gone')
    with pytest.raises(ConnectionError):
        keycard.verify_pin(PIN)
    sent = applet.transport.sent

    with pytest.raises(InvalidStateError, match='close'):
        keycard.pair(PAIRING_SECRET)

    assert applet.transport.sent == sent
    keycard.select()
    assert keycard.pair(PAIRING_SECRET).slot == (pairing.slot + 1)


def test_channel_still_works_after_pair_was_refused():
    keycard = v3_keycard(V3Card())

    with pytest.raises(InvalidStateError):
        keycard.pair(PAIRING_SECRET)

    assert keycard.verify_pin(PIN)


def test_pair_works_after_selecting_the_applet_again():
    keycard = v3_keycard(V3Card())
    pairing = keycard.pairing

    keycard.select()

    assert keycard.pair(PAIRING_SECRET).slot == (pairing.slot + 1)


def test_pair_on_a_v2_card_with_a_channel_open_is_unsupported():
    applet = Applet4()
    keycard = applet.open_channel()
    sent = applet.transport.sent

    with pytest.raises(UnsupportedByAppletError, match='Secure Channel V1'):
        keycard.pair(PAIRING_SECRET)

    assert applet.transport.sent == sent
    assert keycard.is_secure_channel_open


def initialized_v3_applet():
    applet = Applet3()
    keycard = selected_v3_keycard(applet.transport)
    keycard.init(PIN, PUK, PAIRING_SECRET)
    keycard.select()
    return applet, keycard


def test_pair_sends_the_pairing_mode_and_keeps_the_card_key():
    applet, keycard = initialized_v3_applet()
    sent = applet.transport.sent

    pairing = keycard.pair(PAIRING_SECRET, constants.PairingMode.EPHEMERAL)

    assert applet.transport.sent == sent + 2
    first = applet.transport.apdus[sent]
    assert (first[1], first[2], first[3]) == (constants.INS_PAIR, 0x00, 0x01)
    assert pairing.slot == 0xFF
    assert pairing.key == applet.fake.pairings[0xFF]
    assert keycard.pairing == pairing


def test_pair_with_the_wrong_secret_raises_cryptogram_mismatch():
    applet, keycard = initialized_v3_applet()
    sent = applet.transport.sent

    with pytest.raises(InvalidResponseError, match='Card cryptogram mismatch'):
        keycard.pair(bytes(32))

    assert applet.transport.sent == sent + 1
    assert keycard.pairing is None


def test_pair_persistent_with_no_free_slot_raises_6a84():
    applet, keycard = initialized_v3_applet()
    applet.fake.pairings = {slot: bytes(32) for slot in range(10)}

    with pytest.raises(APDUError) as error:
        keycard.pair(PAIRING_SECRET, constants.PairingMode.PERSISTENT)

    assert error.value.sw == 0x6A84
    assert keycard.pairing is None


def test_pair_checks_the_secret_before_the_open_channel():
    applet = Applet3()
    keycard = applet.open_channel()
    sent = applet.transport.sent

    with pytest.raises(ValueError, match='32 bytes'):
        keycard.pair(bytes(31))

    assert applet.transport.sent == sent
    assert keycard.is_secure_channel_open


SIGNING_KEY = ec.derive_private_key(1, ec.SECP256K1())


SIGNING_PUBLIC_KEY = SIGNING_KEY.public_key().public_bytes(
    Encoding.X962, PublicFormat.UncompressedPoint)


def signature(digest):
    r, s = decode_dss_signature(
        SIGNING_KEY.sign(digest, ec.ECDSA(Prehashed(hashes.SHA256()))))
    integers = tlv(0x02, r.to_bytes(33, 'big')) + tlv(
        0x02, s.to_bytes(33, 'big'))
    return tlv(0xA0, tlv(0x80, SIGNING_PUBLIC_KEY) + tlv(0x30, integers))


DIGEST = bytes(32)
SIGNATURE = signature(DIGEST)
EXPORTED_KEY = tlv(0xA1, tlv(0x80, CARD_PUBLIC_KEY))
EXPORTED_PRIVATE_KEY = tlv(0xA1, tlv(0x81, SEED))


@pytest.mark.parametrize('call,ins,reply', [
    (lambda kc: kc.derive_key("m/44'"), constants.INS_DERIVE_KEY, b''),
    (
        lambda kc: kc.set_pinless_path("m/44'"),
        constants.INS_SET_PINLESS_PATH, b'',
    ),
    (
        lambda kc: kc.change_pairing_secret('secret'),
        constants.INS_CHANGE_SECRET, b'',
    ),
    (lambda kc: kc.get_key_path, constants.INS_GET_STATUS, b''),
    (lambda kc: kc.sign_pinless(DIGEST), constants.INS_SIGN, SIGNATURE),
    (
        lambda kc: kc.sign_with_path(DIGEST, "m/44'", make_current=True),
        constants.INS_SIGN, SIGNATURE,
    ),
    (
        lambda kc: kc.export_key(
            constants.DerivationOption.DERIVE, True, "m/44'",
            make_current=True),
        constants.INS_EXPORT_KEY, EXPORTED_KEY,
    ),
    (
        lambda kc: kc.export_key(
            constants.DerivationOption.DERIVE_AND_MAKE_CURRENT, True,
            "m/44'"),
        constants.INS_EXPORT_KEY, EXPORTED_KEY,
    ),
], ids=[
    'derive_key', 'set_pinless_path', 'change_pairing_secret',
    'get_key_path', 'sign_pinless', 'sign_with_path-make_current',
    'export_key-make_current', 'export_key-derive_and_make_current',
])
def test_current_key_operations_reach_only_a_v1_card(card, call, ins, reply):
    keycard = card.verified()
    sent = card.transport.sent

    if keycard.secure_channel_version == SecureChannelVersion.V1:
        card.fake.replies[ins] = (reply, 0x9000)
        call(keycard)
        assert card.fake.inner_apdus[-1][1] == ins
    else:
        with pytest.raises(
                UnsupportedByAppletError, match='Secure Channel V1'):
            call(keycard)
        assert card.transport.sent == sent
        assert keycard.is_secure_channel_open


def test_unblock_pin_joins_puk_and_pin():
    card = V3Card()
    kc = v3_keycard(card)
    block_pin(kc)

    kc.unblock_pin(PUK, '654321')

    assert card.inner_apdus[-1] == (
        bytes.fromhex('8022000012') + b'123456789012654321')


def test_unblock_pin_leaves_the_pin_verified(card):
    keycard = card.open_channel()
    card.block_pin()

    keycard.unblock_pin(PUK, '654321')

    assert keycard.is_pin_verified
    assert keycard.verify_pin('654321')


@pytest.mark.parametrize('verified', [True, False])
def test_unblock_pin_refused_while_not_blocked_keeps_verification(
        card, verified):
    keycard = card.verified() if verified else card.open_channel()

    with pytest.raises(APDUError) as error:
        keycard.unblock_pin(PUK, '654321')

    assert error.value.sw == 0x6985
    assert keycard.is_pin_verified is verified


@pytest.mark.parametrize('error', [WrongPUKError, APDUError],
                         ids=['wrong_puk', 'other_error'])
def test_unblock_pin_refused_otherwise_clears_verification(card, error):
    keycard = card.verified()
    # Wrong PINs would end the verification this test starts from.
    card.block_pin()
    if error is not WrongPUKError:
        card.refuse_unblock_pin(0x6F00)

    with pytest.raises(error) as raised:
        keycard.unblock_pin('000000000000', '654321')

    assert type(raised.value) is error
    assert not keycard.is_pin_verified


@pytest.mark.parametrize('puk,new_pin,error,message', [
    ('12345678901A', '654321', ValueError, 'PUK must be 12 digits'),
    (PUK, '65432A', ValueError, 'PIN must be 6 digits'),
    ('12345678901', '1234567', ValueError, 'PUK must be 12 digits'),
    (PUK, '1234567', ValueError, 'PIN must be 6 digits'),
    (b'987654321098', b'123456', TypeError, 'PUK must be a string'),
    (PUK, b'123456', TypeError, 'PIN must be a string'),
], ids=['puk-letter', 'pin-letter', 'split', 'pin-length', 'bytes', 'mixed'])
def test_unblock_pin_checks_puk_and_pin_without_sending(
        card, puk, new_pin, error, message):
    keycard = card.open_channel()
    card.block_pin()
    sent = card.transport.sent

    with pytest.raises(error, match=message):
        keycard.unblock_pin(puk, new_pin)

    assert card.transport.sent == sent


@pytest.mark.parametrize('slot,p1', [
    ((), 0x00),
    ((constants.StorageSlot.CASH,), 0x02),
    ((2,), 0x02),
], ids=['default', 'cash', 'int'])
def test_store_data_sends_the_slot(slot, p1):
    card = V3Card()
    kc = verified_v3_keycard(card)

    kc.store_data(b'testdata', *slot)

    assert card.inner_apdus[-1] == (
        bytes([0x80, 0xE2, p1, 0x00, 8]) + b'testdata')


@pytest.mark.parametrize('slot,p1', [
    ((), 0x00),
    ((constants.StorageSlot.CASH,), 0x02),
    ((0,), 0x00),
    ((1,), 0x01),
    ((2,), 0x02),
], ids=['default', 'cash', 'int-0', 'int-1', 'int-2'])
def test_get_data_reads_the_slot(slot, p1):
    card = V3Card()
    kc = v3_keycard(card)
    card.replies[constants.INS_GET_DATA] = (b'data', 0x9000)

    assert kc.get_data(*slot) == b'data'

    assert card.inner_apdus[-1] == bytes([0x80, 0xCA, p1, 0x00, 0x00])


NDEF = bytes(range(256)) * 2


@pytest.mark.parametrize('slot', [
    constants.StorageSlot.NDEF, 1], ids=['member', 'int'])
def test_store_data_sends_ndef_in_chunks(slot):
    card = V3Card()
    kc = verified_v3_keycard(card)
    before = len(card.inner_apdus)

    kc.store_data(NDEF[:300], slot)

    assert card.inner_apdus[before:] == [
        bytes.fromhex('80E20100DC') + NDEF[:220],
        bytes.fromhex('80E2013750') + NDEF[220:300],
    ]


def test_store_data_sends_short_ndef_in_one_chunk():
    card = V3Card()
    kc = verified_v3_keycard(card)
    before = len(card.inner_apdus)

    kc.store_data(b'\x00\x03abc', constants.StorageSlot.NDEF)

    assert card.inner_apdus[before:] == [
        bytes.fromhex('80E2010005') + b'\x00\x03abc']


@pytest.mark.parametrize('data,slot,match', [
    (b'a' * 128, constants.StorageSlot.PUBLIC, '^Data too long'),
    (NDEF + b'a', constants.StorageSlot.NDEF, 'NDEF data too long'),
], ids=['public', 'ndef'])
def test_store_data_refuses_too_long_data_without_sending(data, slot, match):
    transport = FailingOnce(V3Card())
    kc = verified_v3_keycard(transport)
    sent = transport.sent

    with pytest.raises(ValueError, match=match):
        kc.store_data(data, slot)

    assert transport.sent == sent


def test_store_data_sends_ndef_in_one_command_before_3_2():
    card = V3Card()
    card.version = (3, 1)
    kc = verified_v3_keycard(card)
    before = len(card.inner_apdus)

    kc.store_data(b'\x00\x03abc', constants.StorageSlot.NDEF)

    assert card.inner_apdus[before:] == [
        bytes.fromhex('80E2010005') + b'\x00\x03abc']


def test_store_data_refuses_long_ndef_before_3_2_without_sending():
    card = V3Card()
    card.version = (3, 1)
    transport = FailingOnce(card)
    kc = verified_v3_keycard(transport)
    sent = transport.sent

    with pytest.raises(ValueError, match='^Data too long'):
        kc.store_data(bytes(128), constants.StorageSlot.NDEF)

    assert transport.sent == sent


INVALID_SLOTS = [3, -1, 256, 'PUBLIC', '0', None]


@pytest.mark.parametrize('slot', INVALID_SLOTS)
def test_store_data_refuses_an_invalid_slot_without_sending(slot):
    transport = FailingOnce(V3Card())
    kc = verified_v3_keycard(transport)
    sent = transport.sent

    with pytest.raises(ValueError):
        kc.store_data(b'abc', slot)

    assert transport.sent == sent


@pytest.mark.parametrize('channel', [True, False], ids=['secure', 'plain'])
@pytest.mark.parametrize('slot', INVALID_SLOTS)
def test_get_data_refuses_an_invalid_slot_without_sending(slot, channel):
    transport = FailingOnce(V3Card())
    kc = v3_keycard(transport) if channel else selected_v3_keycard(transport)
    sent = transport.sent

    with pytest.raises(ValueError):
        kc.get_data(slot)

    assert transport.sent == sent


def test_store_data_needs_a_verified_pin_before_sending():
    transport = FailingOnce(V3Card())
    kc = v3_keycard(transport)
    sent = transport.sent

    with pytest.raises(PINNotVerifiedError):
        kc.store_data(b'abc')

    assert transport.sent == sent


@pytest.mark.parametrize('call', [
    lambda kc: kc.store_data(b'abc'),
    lambda kc: kc.store_data(b'a' * 128),
    lambda kc: kc.store_data(NDEF + b'a', constants.StorageSlot.NDEF),
    lambda kc: kc.store_data(b'abc', 3),
], ids=['valid', 'too-long', 'ndef-too-long', 'invalid-slot'])
@pytest.mark.parametrize('how', ['failing', 'tampered', 'select'])
def test_store_data_needs_an_open_channel_before_sending(call, how):
    transport = TamperingOnce(V3Card())
    kc = verified_v3_keycard(transport)
    close_the_channel(transport, kc, how)
    sent = transport.sent

    with pytest.raises(
            SecureChannelNotOpenError,
            match='Secure Channel must be satisfied'):
        call(kc)

    assert transport.sent == sent


@pytest.mark.parametrize('slot,p1', [
    ((), 0x00),
    ((constants.StorageSlot.NDEF,), 0x01),
    ((2,), 0x02),
], ids=['default', 'ndef', 'int'])
def test_get_data_without_a_channel_is_sent_plain(slot, p1):
    card = V3Card()
    transport = FailingOnce(card)
    kc = selected_v3_keycard(transport)
    kc.init(PIN, PUK, PAIRING_SECRET)
    kc.select()
    card.replies[constants.INS_GET_DATA] = (b'data', 0x9000)

    assert kc.get_data(*slot) == b'data'

    assert transport.apdus[-1] == bytes([0x80, 0xCA, p1, 0x00, 0x00])


def test_get_data_reads_ndef_once_before_applet_4():
    card = V3Card()
    kc = v3_keycard(card)
    before = len(card.inner_apdus)
    first = (298).to_bytes(2, 'big') + bytes(221)
    card.replies[constants.INS_GET_DATA] = (first, 0x9000)

    assert kc.get_data(constants.StorageSlot.NDEF) == first

    assert card.inner_apdus[before:] == [bytes.fromhex('80CA010000')]


PATH = "m/44'/60'/0'/0/0"
PATH_DATA = bytes.fromhex('8000002c8000003c800000000000000000000000')


@pytest.mark.parametrize('call,p1,p2,data', [
    (
        lambda kc: kc.export_key(
            constants.DerivationOption.DERIVE, True, PATH,
            make_current=True),
        0x02, 0x01, PATH_DATA,
    ),
    (
        lambda kc: kc.export_key(
            constants.DerivationOption.DERIVE, False, '../0/0'),
        0x41, 0x00, bytes(8),
    ),
    (lambda kc: kc.export_current_key(), 0x00, 0x00, b''),
    (lambda kc: kc.export_current_key(public_only=True), 0x00, 0x01, b''),
], ids=[
    'derive-make_current', 'from_parent', 'current', 'current-public_only',
])
def test_export_key_sends_the_options(call, p1, p2, data):
    card = V3Card()
    kc = verified_v3_keycard(card)
    if p2 == constants.KeyExportOption.PUBLIC_ONLY:
        reply, key = EXPORTED_KEY, ExportedKey(public_key=CARD_PUBLIC_KEY)
    else:
        reply, key = EXPORTED_PRIVATE_KEY, ExportedKey(private_key=SEED)
    card.replies[constants.INS_EXPORT_KEY] = (reply, 0x9000)

    assert call(kc) == key

    assert card.inner_apdus[-1] == (
        bytes([0x80, 0xC2, p1, p2, len(data)]) + data)


def test_export_key_reply_without_the_template_raises():
    card = V3Card()
    kc = verified_v3_keycard(card)
    card.replies[constants.INS_EXPORT_KEY] = (
        tlv(0x80, CARD_PUBLIC_KEY), 0x9000)

    with pytest.raises(InvalidResponseError, match='No template 0xA1'):
        kc.export_current_key()


def test_export_extended_public_key_sends_p2_2():
    card = V3Card()
    kc = verified_v3_keycard(card)
    chain_code = b'\x02' * 32
    card.replies[constants.INS_EXPORT_KEY] = (
        tlv(0xA1, tlv(0x80, CARD_PUBLIC_KEY) + tlv(0x82, chain_code)),
        0x9000)

    key = kc.export_extended_public_key("m/44'")

    assert card.inner_apdus[-1] == bytes.fromhex('80C20102048000002C')
    assert key == ExportedKey(
        public_key=CARD_PUBLIC_KEY, chain_code=chain_code)
    assert key.is_extended


@pytest.mark.parametrize('call,reply,match', [
    (
        lambda kc: kc.export_key(
            constants.DerivationOption.DERIVE, True, "m/44'"),
        EXPORTED_PRIVATE_KEY, 'No tag 0x80',
    ),
    (lambda kc: kc.export_current_key(), EXPORTED_KEY, 'No tag 0x81'),
    (
        lambda kc: kc.export_extended_public_key("m/44'"),
        EXPORTED_KEY, 'No tag 0x82',
    ),
    (
        lambda kc: kc.export_current_key(public_only=True),
        tlv(0xA1, tlv(0x80, CARD_PUBLIC_KEY[:33])), 'is 33 bytes, not 65',
    ),
], ids=[
    'public', 'private', 'extended', 'short_public_key',
])
def test_export_reply_without_what_the_export_guarantees_raises(
        card, call, reply, match):
    keycard = card.verified()
    card.fake.replies[constants.INS_EXPORT_KEY] = (reply, 0x9000)

    with pytest.raises(InvalidResponseError, match=match):
        call(keycard)


@pytest.mark.parametrize('call', [
    lambda kc: kc.export_key(constants.DerivationOption.DERIVE, True, PATH),
    lambda kc: kc.export_current_key(),
    lambda kc: kc.export_extended_public_key("m/44'"),
], ids=['export_key', 'export_current_key', 'export_extended_public_key'])
def test_export_key_needs_a_verified_pin_before_sending(call):
    transport = FailingOnce(V3Card())
    kc = v3_keycard(transport)
    sent = transport.sent

    with pytest.raises(PINNotVerifiedError):
        call(kc)

    assert transport.sent == sent


@pytest.mark.parametrize('call,error,match', [
    (
        lambda kc: kc.export_key(
            constants.DerivationOption.DERIVE, True, 'm/0',
            source=constants.DerivationSource.CURRENT),
        TypeError, 'source',
    ),
    (
        lambda kc: kc.export_key(
            constants.DerivationOption.DERIVE, True, bytes(4)),
        TypeError, 'Path must be a string',
    ),
    (
        lambda kc: kc.export_extended_public_key(bytes(4)),
        TypeError, 'Path must be a string',
    ),
    (
        lambda kc: kc.export_key(constants.DerivationOption.DERIVE, True),
        ValueError, 'Keypath required',
    ),
    (
        lambda kc: kc.export_key(constants.DerivationOption.DERIVE, True, 1),
        TypeError, 'Path must be a string',
    ),
    (
        lambda kc: kc.export_extended_public_key('m'),
        ValueError, 'at least one component',
    ),
], ids=[
    'no_source', 'byte_path', 'extended_byte_path', 'no_path', 'type',
    'no_component',
])
def test_export_key_checks_its_arguments_before_sending(call, error, match):
    transport = FailingOnce(V3Card())
    kc = verified_v3_keycard(transport)
    sent = transport.sent

    with pytest.raises(error, match=match):
        call(kc)

    assert transport.sent == sent


@pytest.mark.parametrize('applet,call', [
    (Applet3, lambda kc: kc.derive_key(bytes(4))),
    (Applet3, lambda kc: kc.set_pinless_path(bytes(4))),
    (Applet3, lambda kc: kc.sign_with_path(DIGEST, bytes(4))),
    (Applet4, lambda kc: kc.sign_with_path(DIGEST, bytes(4))),
    (Applet4, lambda kc: kc.export_lee(bytes(4))),
    (Applet4, lambda kc: kc.export_bip85(bytes(4), 32)),
    (Applet4, lambda kc: kc.ecdh(SIGNING_PUBLIC_KEY, bytes(4))),
], ids=[
    'derive_key', 'set_pinless_path', 'sign_with_path_v3',
    'sign_with_path_v4', 'export_lee', 'export_bip85', 'ecdh',
])
def test_a_byte_path_is_refused_before_sending(applet, call):
    applet = applet()
    kc = applet.verified()
    sent = applet.transport.sent

    with pytest.raises(TypeError, match='^Path must be a string$'):
        call(kc)

    assert applet.transport.sent == sent


@pytest.mark.parametrize('call', [
    lambda kc: kc.export_key(constants.DerivationOption.DERIVE, True, './0'),
    lambda kc: kc.export_extended_public_key('../0'),
    lambda kc: kc.export_extended_public_key('.'),
    lambda kc: kc.export_extended_public_key('..'),
], ids=[
    'export_key', 'export_extended_public_key', 'extended_current',
    'extended_parent',
])
def test_export_key_on_applet_4_starts_at_master_before_sending(call):
    applet = Applet4()
    kc = applet.verified()
    sent = applet.transport.sent

    with pytest.raises(ValueError, match='must start at m'):
        call(kc)

    assert applet.transport.sent == sent


@pytest.mark.parametrize('call,p1,path', [
    (lambda kc: kc.sign(DIGEST), 0x00, b''),
    (lambda kc: kc.sign_with_path(DIGEST, PATH), 0x01, PATH_DATA),
    (
        lambda kc: kc.sign_with_path(DIGEST, PATH, make_current=True),
        0x02, PATH_DATA,
    ),
    (lambda kc: kc.sign_with_path(DIGEST, '../0'), 0x41, bytes(4)),
    (lambda kc: kc.sign_with_path(DIGEST, './0'), 0x81, bytes(4)),
    (lambda kc: kc.sign_pinless(DIGEST), 0x03, b''),
], ids=[
    'current', 'with_path', 'with_path-make_current', 'from_parent',
    'from_current', 'pinless',
])
def test_sign_sends_the_derivation_option(call, p1, path):
    card = V3Card()
    kc = verified_v3_keycard(card)
    card.replies[constants.INS_SIGN] = (SIGNATURE, 0x9000)

    result = call(kc)

    data = DIGEST + path
    assert card.inner_apdus[-1] == (
        bytes([0x80, 0xC0, p1, 0x00, len(data)]) + data)
    assert result.public_key == SIGNING_PUBLIC_KEY
    SIGNING_KEY.public_key().verify(
        result.signature_der, DIGEST, ec.ECDSA(Prehashed(hashes.SHA256())))


def test_sign_schnorr_is_refused_on_applet_3():
    card = V3Card()
    kc = verified_v3_keycard(card)
    sent = len(card.inner_apdus)

    with pytest.raises(UnsupportedByAppletError, match='applet 4.0'):
        kc.sign(DIGEST, constants.SigningAlgorithm.SCHNORR_BIP340, bytes(32))

    assert len(card.inner_apdus) == sent


PINLESS_SIGN = bytes([0x80, 0xC0, 0x03, 0x00, len(DIGEST)]) + DIGEST


def test_sign_pinless_without_a_channel_sends_sign_plain():
    card = V3Card()
    transport = FailingOnce(card)
    kc = selected_v3_keycard(transport)
    kc.init(PIN, PUK, PAIRING_SECRET)
    kc.select()
    card.replies[constants.INS_SIGN] = (SIGNATURE, 0x9000)
    sent = len(transport.apdus)

    result = kc.sign_pinless(DIGEST)

    assert transport.apdus[sent:] == [PINLESS_SIGN]
    assert result.public_key == SIGNING_PUBLIC_KEY
    SIGNING_KEY.public_key().verify(
        result.signature_der, DIGEST, ec.ECDSA(Prehashed(hashes.SHA256())))


def test_sign_pinless_with_a_channel_open_goes_through_it():
    card = V3Card()
    transport = FailingOnce(card)
    kc = v3_keycard(transport)
    card.replies[constants.INS_SIGN] = (SIGNATURE, 0x9000)
    sent = len(transport.apdus)

    result = kc.sign_pinless(DIGEST)

    assert card.inner_apdus[-1] == PINLESS_SIGN
    assert len(transport.apdus) == sent + 1
    assert transport.apdus[-1] != PINLESS_SIGN
    assert result.public_key == SIGNING_PUBLIC_KEY


def test_sign_pinless_after_the_channel_closed_sends_sign_plain():
    card = V3Card()
    transport = TamperingOnce(card)
    kc = verified_v3_keycard(transport)
    close_the_channel(transport, kc, 'select')
    card.replies[constants.INS_SIGN] = (SIGNATURE, 0x9000)
    sent = len(transport.apdus)

    result = kc.sign_pinless(DIGEST)

    assert transport.apdus[sent:] == [PINLESS_SIGN]
    assert result.public_key == SIGNING_PUBLIC_KEY


@pytest.mark.parametrize('call', [
    lambda kc: kc.sign(DIGEST),
    lambda kc: kc.sign_with_path(DIGEST, PATH),
], ids=['current', 'with_path'])
def test_sign_needs_a_verified_pin_before_sending(call):
    transport = FailingOnce(V3Card())
    kc = v3_keycard(transport)
    sent = transport.sent

    with pytest.raises(PINNotVerifiedError, match='PIN verification'):
        call(kc)

    assert transport.sent == sent


def test_sign_checks_its_arguments_before_the_pin():
    transport = FailingOnce(V3Card())
    kc = v3_keycard(transport)
    sent = transport.sent

    with pytest.raises(ValueError, match='Digest must be exactly 32 bytes'):
        kc.sign(bytes(31))

    assert transport.sent == sent


@pytest.mark.parametrize('call,error,match', [
    (lambda kc: kc.sign(bytes(31)), ValueError, 'Digest must be'),
    (lambda kc: kc.sign(DIGEST, tweak=DIGEST), ValueError, 'only used with'),
    (
        lambda kc: kc.sign(
            DIGEST, constants.SigningAlgorithm.SCHNORR_BIP340, bytes(31)),
        ValueError, 'Tweak must be',
    ),
    (lambda kc: kc.sign(DIGEST, 0xFF), NotImplementedError, 'algorithm 255'),
    (lambda kc: kc.sign_with_path(DIGEST, ''), ValueError, '^Empty path$'),
    (
        lambda kc: kc.sign_with_path(DIGEST, None), TypeError,
        'Path must be a string',
    ),
    (lambda kc: kc.sign_with_path(DIGEST, 'x'), ValueError, 'Invalid'),
    (lambda kc: kc.sign_pinless(bytes(31)), ValueError, 'Digest must be'),
], ids=[
    'digest', 'ecdsa_tweak', 'tweak_length', 'algorithm', 'empty_path',
    'no_path', 'invalid_path', 'pinless_digest',
])
def test_sign_checks_its_arguments_before_sending(call, error, match):
    transport = FailingOnce(V3Card())
    kc = verified_v3_keycard(transport)
    sent = transport.sent

    with pytest.raises(error, match=match):
        call(kc)

    assert transport.sent == sent


def test_sign_refuses_a_malformed_reply():
    card = V3Card()
    kc = verified_v3_keycard(card)
    card.replies[constants.INS_SIGN] = (b'\x80\x41' + bytes(65), 0x9000)

    with pytest.raises(InvalidResponseError, match='No public key'):
        kc.sign(DIGEST)


PRIVATE_KEY = (1).to_bytes(32, 'big')
CHAIN_CODE = bytes(range(32))


@pytest.mark.parametrize('key_type,keys,data', [
    (constants.LoadKeyType.BIP39_SEED, {'bip39_seed': SEED}, SEED),
    (
        constants.LoadKeyType.ECC,
        {'public_key': SIGNING_PUBLIC_KEY, 'private_key': PRIVATE_KEY},
        tlv(0xA1, tlv(0x80, SIGNING_PUBLIC_KEY) + tlv(0x81, PRIVATE_KEY))
        + b'\x00',
    ),
    (
        constants.LoadKeyType.EXTENDED_ECC,
        {
            'public_key': SIGNING_PUBLIC_KEY, 'private_key': PRIVATE_KEY,
            'chain_code': CHAIN_CODE,
        },
        tlv(0xA1, tlv(0x80, SIGNING_PUBLIC_KEY) + tlv(0x81, PRIVATE_KEY)
            + tlv(0x82, CHAIN_CODE)),
    ),
    (constants.LoadKeyType.LEE_SEED, {'bip39_seed': SEED}, SEED),
], ids=['bip39_seed', 'ecc', 'extended_ecc', 'lee_seed'])
def test_load_key_sends_the_key(key_type, keys, data):
    card = V3Card()
    kc = verified_v3_keycard(card)
    card.replies[constants.INS_LOAD_KEY] = (b'uid', 0x9000)

    assert kc.load_key(key_type, **keys) == b'uid'

    assert card.inner_apdus[-1] == (
        bytes([0x80, 0xD0, key_type, 0x00, len(data)]) + data)


def test_load_key_lee_seed_sends_p1_4():
    card = V3Card()
    kc = verified_v3_keycard(card)
    card.replies[constants.INS_LOAD_KEY] = (b'uid', 0x9000)

    kc.load_key(constants.LoadKeyType.LEE_SEED, bip39_seed=SEED)

    assert card.inner_apdus[-1][2] == 0x04


def test_load_key_needs_a_verified_pin_before_its_arguments():
    transport = FailingOnce(V3Card())
    kc = v3_keycard(transport)
    sent = transport.sent

    with pytest.raises(PINNotVerifiedError):
        kc.load_key(constants.LoadKeyType.BIP39_SEED, bip39_seed=b'\x01')

    assert transport.sent == sent


def test_load_key_checks_its_arguments_before_sending():
    transport = FailingOnce(V3Card())
    kc = verified_v3_keycard(transport)
    sent = transport.sent

    with pytest.raises(ValueError, match='Seed must be 16 to 64 bytes'):
        kc.load_key(constants.LoadKeyType.BIP39_SEED, bip39_seed=b'\x01')

    assert transport.sent == sent


def test_generate_mnemonic_reads_the_word_indexes():
    card = V3Card()
    kc = v3_keycard(card)
    card.replies[constants.INS_GENERATE_MNEMONIC] = (
        bytes.fromhex('000007ff0539002a'), 0x9000)

    assert kc.generate_mnemonic(checksum_size=6) == [0, 2047, 1337, 42]

    assert card.inner_apdus[-1] == bytes([0x80, 0xD2, 0x06, 0x00, 0x00])


@pytest.mark.parametrize('checksum_size', [2, 3, 9])
def test_generate_mnemonic_checks_the_checksum_size_before_sending(
        checksum_size):
    transport = FailingOnce(V3Card())
    kc = v3_keycard(transport)
    sent = transport.sent

    with pytest.raises(ValueError, match='between 4 and 8'):
        kc.generate_mnemonic(checksum_size=checksum_size)

    assert transport.sent == sent


def test_generate_mnemonic_odd_length_reply_raises():
    card = V3Card()
    kc = v3_keycard(card)
    card.replies[constants.INS_GENERATE_MNEMONIC] = (b'\x00\x01\x02', 0x9000)

    with pytest.raises(
            InvalidResponseError,
            match='Response must contain an even number of bytes'):
        kc.generate_mnemonic()


def test_generate_key_returns_the_key_uid():
    card = V3Card()
    kc = verified_v3_keycard(card)
    card.replies[constants.INS_GENERATE_KEY] = (b'\x01' * 32, 0x9000)

    assert kc.generate_key() == b'\x01' * 32

    assert card.inner_apdus[-1] == bytes([0x80, 0xD4, 0x00, 0x00, 0x00])


def test_generate_key_refused_raises_the_status_word():
    card = V3Card()
    kc = verified_v3_keycard(card)
    card.replies[constants.INS_GENERATE_KEY] = (b'', 0x6A80)

    with pytest.raises(APDUError) as error:
        kc.generate_key()

    assert error.value.sw == 0x6A80


def test_generate_key_needs_a_verified_pin_before_sending():
    transport = FailingOnce(V3Card())
    kc = v3_keycard(transport)
    sent = transport.sent

    with pytest.raises(PINNotVerifiedError, match='PIN verification'):
        kc.generate_key()

    assert transport.sent == sent


def test_remove_key_sends_remove_key():
    card = V3Card()
    kc = verified_v3_keycard(card)

    assert kc.remove_key() is None

    assert card.inner_apdus[-1] == bytes([0x80, 0xD3, 0x00, 0x00, 0x00])


@pytest.mark.parametrize('path,inner', [
    ("m/44'", bytes.fromhex('80D10000048000002C')),
    ('m', bytes.fromhex('80D1000000')),
    ('../0', bytes.fromhex('80D140000400000000')),
    ('./0', bytes.fromhex('80D180000400000000')),
])
def test_derive_key_sends_the_path(path, inner):
    card = V3Card()
    kc = verified_v3_keycard(card)

    kc.derive_key(path)

    assert card.inner_apdus[-1] == inner


@pytest.mark.parametrize('path,inner', [
    (
        "m/44'/60'/0'/0/0",
        bytes.fromhex('80C1000014') + bytes.fromhex(
            '8000002C8000003C800000000000000000000000'),
    ),
    ('', bytes.fromhex('80C1000000')),
])
def test_set_pinless_path_sends_the_path(path, inner):
    card = V3Card()
    kc = verified_v3_keycard(card)

    kc.set_pinless_path(path)

    assert card.inner_apdus[-1] == inner


@pytest.mark.parametrize('path', ['./5', '../5', '5', '../0'])
def test_set_pinless_path_starts_at_master_before_sending(path):
    transport = FailingOnce(V3Card())
    kc = verified_v3_keycard(transport)
    sent = transport.sent

    with pytest.raises(ValueError, match='must start at m'):
        kc.set_pinless_path(path)

    assert transport.sent == sent


@pytest.mark.parametrize('path', [None, b''])
def test_set_pinless_path_takes_a_string_only(path):
    transport = FailingOnce(V3Card())
    kc = verified_v3_keycard(transport)
    sent = transport.sent

    with pytest.raises(TypeError, match='Path must be a string'):
        kc.set_pinless_path(path)

    assert transport.sent == sent


BIP85_PATH = "m/83696968'/0'/0'"
ECDH_PATH = "m/44'/1237'/0'/0/0"


@pytest.mark.parametrize('call', [
    lambda kc: kc.generate_key(),
    lambda kc: kc.remove_key(),
    lambda kc: kc.derive_key("m/44'"),
    lambda kc: kc.set_pinless_path("m/44'"),
    lambda kc: kc.generate_mnemonic(),
    lambda kc: kc.export_lee(),
    lambda kc: kc.export_bip85(BIP85_PATH, 32),
    lambda kc: kc.ecdh(SIGNING_PUBLIC_KEY, ECDH_PATH),
    lambda kc: kc.load_key(constants.LoadKeyType.BIP39_SEED, bip39_seed=SEED),
    lambda kc: kc.export_key(constants.DerivationOption.DERIVE, True, PATH),
    lambda kc: kc.export_current_key(),
    lambda kc: kc.export_extended_public_key("m/44'"),
    lambda kc: kc.sign(DIGEST),
    lambda kc: kc.sign_with_path(DIGEST, PATH),
    lambda kc: kc.sign_with_path(DIGEST, PATH, make_current=True),
], ids=[
    'generate_key', 'remove_key', 'derive_key', 'set_pinless_path',
    'generate_mnemonic', 'export_lee', 'export_bip85', 'ecdh', 'load_key',
    'export_key', 'export_current_key', 'export_extended_public_key',
    'sign', 'sign_with_path', 'sign_with_path-make_current',
])
@pytest.mark.parametrize('how', ['failing', 'tampered', 'select'])
def test_key_commands_need_an_open_channel_before_sending(call, how):
    transport = TamperingOnce(V3Card())
    kc = verified_v3_keycard(transport)
    close_the_channel(transport, kc, how)
    sent = transport.sent

    with pytest.raises(
            SecureChannelNotOpenError,
            match='Secure Channel must be satisfied'):
        call(kc)

    assert transport.sent == sent


@pytest.mark.parametrize('call', [
    lambda kc: kc.derive_key('x'),
    lambda kc: kc.set_pinless_path('../5'),
    lambda kc: kc.generate_mnemonic(checksum_size=2),
    lambda kc: kc.export_lee('./0'),
    lambda kc: kc.export_bip85(BIP85_PATH, 0),
    lambda kc: kc.ecdh(b'\x04', ECDH_PATH),
    lambda kc: kc.load_key(constants.LoadKeyType.BIP39_SEED, bip39_seed=b''),
    lambda kc: kc.export_key(constants.DerivationOption.DERIVE, True, b'\x01'),
    lambda kc: kc.export_extended_public_key('m'),
    lambda kc: kc.sign(bytes(31)),
    lambda kc: kc.sign(DIGEST, constants.SigningAlgorithm.SCHNORR_BIP340),
    lambda kc: kc.sign_with_path(DIGEST, ''),
], ids=[
    'derive_key', 'set_pinless_path', 'generate_mnemonic', 'export_lee',
    'export_bip85', 'ecdh', 'load_key', 'export_key',
    'export_extended_public_key', 'sign-digest', 'sign-schnorr',
    'sign_with_path',
])
def test_key_commands_check_the_channel_before_their_arguments(call):
    transport = TamperingOnce(V3Card())
    kc = verified_v3_keycard(transport)
    close_the_channel(transport, kc, 'failing')
    sent = transport.sent

    with pytest.raises(
            SecureChannelNotOpenError,
            match='Secure Channel must be satisfied'):
        call(kc)

    assert transport.sent == sent


APPLET_4_COMMANDS = pytest.mark.parametrize('name,call', [
    ('export_lee', lambda kc: kc.export_lee()),
    ('export_bip85', lambda kc: kc.export_bip85(BIP85_PATH, 32)),
    ('ecdh', lambda kc: kc.ecdh(SIGNING_PUBLIC_KEY, ECDH_PATH)),
], ids=['export_lee', 'export_bip85', 'ecdh'])


@APPLET_4_COMMANDS
def test_applet_4_commands_are_refused_on_applet_3_before_sending(
        name, call):
    transport = FailingOnce(V3Card())
    kc = verified_v3_keycard(transport)
    sent = transport.sent

    with pytest.raises(
            UnsupportedByAppletError,
            match=f'^{name} needs applet 4.0 or later$'):
        call(kc)

    assert transport.sent == sent


@APPLET_4_COMMANDS
def test_applet_4_commands_check_the_pin_before_the_applet(name, call):
    transport = FailingOnce(V3Card())
    kc = v3_keycard(transport)
    sent = transport.sent

    with pytest.raises(PINNotVerifiedError):
        call(kc)

    assert transport.sent == sent


def test_state_is_a_card_state_that_cannot_be_replaced():
    kc = KeyCard(MagicMock())

    assert isinstance(kc.state, CardState)
    with pytest.raises(AttributeError):
        kc.state = CardState()


def test_properties_read_the_state():
    kc = KeyCard(MagicMock())
    session = open_session()
    kc.state.selected(application_info((3, 2)))
    kc.state.channel_opened(session)
    kc.state.paired(Pairing(1, bytes(32)))
    kc.state.pin_rejected(2)
    kc.state.puk_rejected(4)

    assert kc.is_selected
    assert kc.version == (3, 2)
    assert kc.secure_channel_version == SecureChannelVersion.V1
    assert kc.card_public_key == CARD_PUBLIC_KEY
    assert kc.identity_certificate is None
    assert kc.is_initialized
    assert kc.session is session
    assert kc.is_secure_channel_open
    assert not kc.is_pin_verified
    assert (kc.pin_tries_left, kc.puk_tries_left) == (2, 4)
    assert kc.pairing == Pairing(1, bytes(32))


@pytest.mark.parametrize('name', [
    'session', 'card_public_key', 'pin_tries_left', 'puk_tries_left'])
def test_attributes_from_the_card_cannot_be_assigned(name):
    kc = KeyCard(MagicMock())

    with pytest.raises(AttributeError):
        setattr(kc, name, None)


def test_assigning_pairing_reports_it_to_the_state():
    kc = KeyCard(MagicMock())

    kc.pairing = Pairing(3, b'key')

    assert kc.state.pairing == Pairing(3, b'key')


def test_v1_response_that_fails_verification_closes_the_channel():
    transport = TamperingOnce(V3Card())
    keycard = verified_v3_keycard(transport)
    transport.tamper = True

    with pytest.raises(InvalidResponseError, match='failed authentication'):
        keycard.status

    assert not keycard.is_secure_channel_open
    with pytest.raises(SecureChannelNotOpenError):
        keycard.status
