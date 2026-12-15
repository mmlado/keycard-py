from hashlib import sha256, sha512

import pytest

from keycard import constants
from keycard.apdu import APDUResponse
from keycard.crypto.ecdh import ecdh_shared_secret, generate_key_pair
from keycard.exceptions import APDUError, PINBlockedError, WrongPUKError
from keycard.keycard import KeyCard
from keycard.secure_channel import SecureChannelV1
from keycard.secure_channel.v1 import one_shot_encrypt

from tests.v3_card import BLOCK, V3Card, aes_cbc, cbc_mac_of

PIN = '123456'
PUK = '123456789012'
PAIRING_SECRET = bytes(range(32))
SELECT = bytes([0x00, 0xA4, 0x04, 0x00, 0x08]) + constants.KEYCARD_AID


def initialized(card):
    keycard = KeyCard(card)
    keycard.select()
    keycard.init(PIN, PUK, PAIRING_SECRET)
    keycard.select()
    return keycard


def opened(card):
    keycard = initialized(card)
    keycard.pair(PAIRING_SECRET)
    keycard.open_secure_channel()
    return keycard


def test_select_before_init_answers_the_bare_key():
    response = V3Card().send_apdu(SELECT)

    assert response.status_word == 0x9000
    assert response.data[:2] == b'\x80\x41'
    assert response.data[2] == 0x04
    assert len(response.data) == 67


def test_init_refuses_a_pin_that_is_not_digits():
    card = V3Card()
    keycard = KeyCard(card)
    keycard.select()
    data = one_shot_encrypt(
        keycard.card_public_key, b'12345a' + PUK.encode() + PAIRING_SECRET)

    with pytest.raises(APDUError) as error:
        keycard.send_apdu(ins=constants.INS_INIT, data=data)

    assert error.value.sw == 0x6A80
    assert card.pin is None


def test_verify_pin_refuses_a_pin_that_is_not_six_digits():
    card = V3Card()
    keycard = opened(card)

    with pytest.raises(APDUError) as error:
        keycard.send_secure_apdu(ins=constants.INS_VERIFY_PIN, data=b'1234')

    assert error.value.sw == 0x6A80
    assert card.pin_tries == 3


def test_wrong_pins_block_the_pin_and_the_puk_unblocks_it():
    keycard = opened(V3Card())

    assert not keycard.verify_pin('000000')
    assert not keycard.verify_pin('000000')
    with pytest.raises(PINBlockedError):
        keycard.verify_pin('000000')
    with pytest.raises(PINBlockedError):
        keycard.verify_pin(PIN)
    with pytest.raises(WrongPUKError):
        keycard.unblock_pin('000000000000', '654321')
    assert keycard.puk_tries_left == 4

    keycard.unblock_pin(PUK, '654321')

    assert keycard.verify_pin('654321')


def test_pair_with_a_channel_open_is_refused_under_the_previous_iv():
    keycard = opened(V3Card())
    pair = bytes([0x80, 0x12, 0x00, 0x00, 0x20]) + bytes(32)

    response = keycard.send_raw_apdu(pair)

    assert response.status_word == 0x9000
    with pytest.raises(APDUError) as error:
        keycard.session.unwrap(response)
    assert error.value.sw == 0x6985
    assert keycard.verify_pin(PIN)


def test_unpair_frees_a_slot_of_the_card():
    card = V3Card()
    keycard = opened(card)

    assert keycard.send_secure_apdu(ins=0x13, p1=0) == b''
    assert card.pairings == {}
    assert keycard.send_secure_apdu(ins=0x13, p1=0) == b''
    assert keycard.send_secure_apdu(ins=0x13, p1=9) == b''
    assert keycard.send_secure_apdu(ins=0x13, p1=0xFF) == b''
    with pytest.raises(APDUError) as error:
        keycard.send_secure_apdu(ins=0x13, p1=10)

    assert error.value.sw == 0x6A86
    assert keycard.is_secure_channel_open


def test_select_reports_the_free_slots_of_the_card():
    card = V3Card()
    card.pairing_slots = 5
    keycard = opened(card)

    assert keycard.select().free_pairing_slots == 4


def test_a_second_mutually_authenticate_is_refused():
    keycard = opened(V3Card())
    command = keycard.session.wrap(
        constants.INS_MUTUALLY_AUTHENTICATE, 0, 0, bytes(32))

    response = keycard.send_raw_apdu(command)

    with pytest.raises(APDUError) as error:
        keycard.session.unwrap(response)
    assert error.value.sw == 0x6985
    assert keycard.verify_pin(PIN)


def test_factory_reset_answers_in_plain_with_a_channel_open():
    card = V3Card()
    keycard = opened(card)

    response = keycard.send_raw_apdu(bytes([0x80, 0xFD, 0xAA, 0x55, 0x00]))

    assert response == APDUResponse(b'', 0x9000)
    assert card.pairings == {}
    keycard.select()
    assert not keycard.is_initialized


def test_without_a_channel_the_table_answers_only_plain_instructions():
    card = V3Card()
    card.replies[0xCA] = (b'public', 0x9000)
    card.replies[0xF2] = (b'status', 0x9000)
    keycard = initialized(card)

    assert keycard.get_data() == b'public'
    with pytest.raises(APDUError) as error:
        keycard.send_apdu(ins=0xF2)
    assert error.value.sw == 0x6985


def test_without_a_channel_sign_answers_in_plain_for_every_source():
    card = V3Card()
    card.replies[0xC0] = (b'signature', 0x9000)
    keycard = initialized(card)

    for p1 in (0x03, 0x43, 0x83, 0xC3):
        assert keycard.send_apdu(ins=0xC0, p1=p1) == b'signature'
    with pytest.raises(APDUError) as error:
        keycard.send_apdu(ins=0xC0, p1=0x00)
    assert error.value.sw == 0x6985


def test_the_table_answers_inside_the_channel():
    card = V3Card()
    keycard = opened(card)
    card.replies[0xCA] = (b'public', 0x9000)

    assert keycard.get_data() == b'public'
    assert card.inner_apdus[-1] == b'\x80\xca\x00\x00\x00'
    card.replies[0xF2] = (b'path', 0x9000)
    assert keycard.send_secure_apdu(ins=0xF2, p1=0x01, p2=0x02) == b'path'
    assert card.inner_apdus[-1] == b'\x80\xf2\x01\x02\x00'


def test_an_error_from_the_table_carries_no_data():
    card = V3Card()
    keycard = opened(card)
    card.replies[0xF2] = (bytes(2 * BLOCK), 0x6A88)

    response = keycard.send_raw_apdu(keycard.session.wrap(0xF2, 0, 0, b''))

    assert len(response.data) == 2 * BLOCK
    with pytest.raises(APDUError) as error:
        keycard.session.unwrap(response)
    assert error.value.sw == 0x6A88


def test_a_6982_from_the_table_is_plain_and_keeps_the_channel():
    card = V3Card()
    keycard = opened(card)
    card.replies[0xF2] = (b'', 0x6982)

    response = keycard.send_raw_apdu(keycard.session.wrap(0xF2, 0, 0, b''))

    assert response == APDUResponse(b'', 0x6982)
    assert keycard.verify_pin(PIN)


def test_a_6982_from_the_table_can_be_answered_in_the_channel():
    card = V3Card()
    card.plain_6982 = False
    keycard = opened(card)
    card.replies[0xF2] = (b'', 0x6982)

    response = keycard.send_raw_apdu(keycard.session.wrap(0xF2, 0, 0, b''))

    assert response.status_word == 0x9000 and response.data
    with pytest.raises(APDUError) as error:
        keycard.session.unwrap(response)
    assert error.value.sw == 0x6982
    assert keycard.verify_pin(PIN)


def opened_by_hand(card):
    keycard = initialized(card)
    pairing = keycard.pair(PAIRING_SECRET)
    key, public_key = generate_key_pair()
    response = keycard.send_apdu(ins=0x10, p1=pairing.slot, data=public_key)
    assert keycard.card_public_key is not None
    secret = ecdh_shared_secret(key, keycard.card_public_key)
    digest = sha512(secret + pairing.key + response[:32]).digest()
    enc_key, mac_key = digest[:32], digest[32:]
    channel = SecureChannelV1(enc_key, mac_key, response[32:])
    reply = keycard.send_raw_apdu(channel.wrap(0x11, 0, 0, bytes(32)))
    channel.unwrap(reply)
    return keycard, enc_key, mac_key, reply.data[:BLOCK]


def test_padding_beyond_the_last_block_is_refused():
    card = V3Card()
    keycard, enc_key, mac_key, iv = opened_by_hand(card)
    decrypted = len(card.inner_apdus)
    plain = PIN.encode() + b'\x80' + bytes(9) + bytes(BLOCK)
    ciphertext = aes_cbc(enc_key, iv, plain)
    header = bytes([0x80, 0x20, 0x00, 0x00, BLOCK + len(ciphertext)])
    mac = cbc_mac_of(mac_key, header + bytes(11) + ciphertext)
    channel = SecureChannelV1(enc_key, mac_key, mac)

    response = keycard.send_raw_apdu(header + mac + ciphertext)

    with pytest.raises(APDUError) as error:
        channel.unwrap(response)
    assert error.value.sw == 0x6F05
    assert len(card.inner_apdus) == decrypted
    verify_pin = channel.wrap(0x20, 0, 0, PIN.encode())
    assert channel.unwrap(keycard.send_raw_apdu(verify_pin)) == b''


def test_init_with_too_little_data_answers_6a80():
    card = V3Card()

    response = card.send_apdu(bytes([0x80, 0xFE, 0x00, 0x00, 0x00]))

    assert response == APDUResponse(b'', 0x6A80)


def test_select_between_the_pair_steps_drops_the_card_challenge():
    card = V3Card()
    initialized(card)
    first = card.send_apdu(bytes([0x80, 0x12, 0x00, 0x00, 0x20]) + bytes(32))
    cryptogram = sha256(PAIRING_SECRET + first.data[32:]).digest()
    card.send_apdu(SELECT)

    response = card.send_apdu(
        bytes([0x80, 0x12, 0x01, 0x00, 0x20]) + cryptogram)

    assert response == APDUResponse(b'', 0x6982)
