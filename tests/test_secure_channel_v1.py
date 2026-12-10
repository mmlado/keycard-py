from hashlib import sha512

import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers import (
    Cipher,
    algorithms,
    modes,
)
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PublicFormat,
)

from keycard.apdu import APDUResponse
from keycard.exceptions import (
    APDUError,
    InvalidResponseError,
    InvalidStateError,
)
from keycard.secure_channel import (
    SecureChannelV1,
    SecureChannelVersion,
    channel_version,
)
from keycard.secure_channel.v1 import (
    cbc_decrypt,
    cbc_encrypt,
    cbc_mac,
    one_shot_encrypt,
)

SHARED_SECRET = b'\x01' * 32
PAIRING_KEY = b'\x02' * 32
SALT = b'\x03' * 32
SEED_IV = b'\x04' * 16
DIGEST = sha512(SHARED_SECRET + PAIRING_KEY + SALT).digest()
ENC_KEY, MAC_KEY = DIGEST[:32], DIGEST[32:]


def _open():
    return SecureChannelV1.from_handshake(
        SHARED_SECRET, PAIRING_KEY, SALT, SEED_IV)


def _card_reads(command, iv):
    """Verifies and decrypts a command as the applet's preprocessAPDU."""
    mac, encrypted = command[5:21], command[21:5 + command[4]]
    assert mac == cbc_mac(MAC_KEY, command[:5] + bytes(11) + encrypted)
    return cbc_decrypt(ENC_KEY, iv, encrypted)


def _mac_reply(encrypted):
    lr = (16 + len(encrypted)) & 0xFF
    mac = cbc_mac(MAC_KEY, bytes([lr]) + bytes(15) + encrypted)
    return APDUResponse(mac + encrypted, 0x9000)


def _card_response(iv, payload, sw=0x9000):
    """A reply as the applet's respond builds it, under the given IV."""
    plaintext = payload + sw.to_bytes(2, 'big')
    return _mac_reply(cbc_encrypt(ENC_KEY, iv, plaintext))


def _command_mac(command):
    return command[5:21]


def test_from_handshake_derives_keys_and_seeds_iv():
    session = _open()

    command = session.wrap(0xCA, 0x00, 0x00, b'testdata')

    assert session.is_open is True
    assert _card_reads(command, SEED_IV) == b'testdata'


def test_constructor_builds_an_open_channel():
    session = SecureChannelV1(ENC_KEY, MAC_KEY, SEED_IV)

    assert session.is_open is True
    assert _card_reads(session.wrap(0xCA, 0, 0, b'x'), SEED_IV) == b'x'


def test_repr_does_not_show_the_keys():
    text = repr(SecureChannelV1(ENC_KEY, MAC_KEY, SEED_IV))

    for key in (ENC_KEY, MAC_KEY):
        assert key.hex() not in text
        assert repr(key) not in text


def test_keeps_its_state_private():
    session = SecureChannelV1(ENC_KEY, MAC_KEY, SEED_IV)

    for name in ('enc_key', 'mac_key', 'iv', 'authenticated',
                 'previous_iv', 'wrap_apdu', 'unwrap_response'):
        assert not hasattr(session, name)
    assert session != SecureChannelV1(ENC_KEY, MAC_KEY, SEED_IV)


@pytest.mark.parametrize("ins", [0x11, 0xCA])
def test_wrap_on_a_closed_channel_raises(ins):
    session = SecureChannelV1(b'\x01' * 32, b'\x02' * 32, bytes(16))
    session.close()

    with pytest.raises(InvalidStateError, match='Secure channel is closed'):
        session.wrap(ins, 0x00, 0x00, b'test')


def test_unwrap_on_a_closed_channel_raises():
    session = _open()
    command = session.wrap(0xCA, 0x00, 0x00, b'')
    response = _card_response(_command_mac(command), b'result')
    session.close()

    with pytest.raises(InvalidStateError, match='Secure channel is closed'):
        session.unwrap(response)


def test_unwrap_on_a_closed_channel_checks_the_outer_status_word_first():
    session = _open()
    session.close()

    with pytest.raises(APDUError) as excinfo:
        session.unwrap(APDUResponse(b'', 0x6982))
    assert excinfo.value.sw == 0x6982


def test_unwrap_256_byte_response():
    session = _open()
    command = session.wrap(0xCA, 0x00, 0x00, b'')
    payload = bytes(range(223))
    response = _card_response(_command_mac(command), payload)
    assert len(response.data) == 256

    assert session.unwrap(response) == payload


def test_unwrap_too_short_response_raises():
    session = _open()
    session.wrap(0xCA, 0x00, 0x00, b'')

    with pytest.raises(InvalidResponseError, match="too short"):
        session.unwrap(APDUResponse(bytes(17), 0x9000))
    assert not session.is_open


@pytest.mark.parametrize("length", [18, 33, 255])
def test_unwrap_reply_that_is_not_whole_blocks_raises(length):
    session = _open()
    session.wrap(0xCA, 0x00, 0x00, b'')

    with pytest.raises(InvalidResponseError, match="whole number of blocks"):
        session.unwrap(APDUResponse(bytes(length), 0x9000))
    assert not session.is_open


def test_unwrap_bad_mac_raises():
    session = _open()
    command = session.wrap(0xCA, 0x00, 0x00, b'')
    response = _card_response(_command_mac(command), b'result')
    tampered = bytes([response.data[0] ^ 1]) + response.data[1:]

    with pytest.raises(InvalidResponseError, match="failed authentication"):
        session.unwrap(APDUResponse(tampered, 0x9000))
    assert not session.is_open


def test_unwrap_reply_without_status_word_raises():
    session = _open()
    command = session.wrap(0xCA, 0x00, 0x00, b'')
    response = _mac_reply(cbc_encrypt(ENC_KEY, _command_mac(command), b'\x01'))

    with pytest.raises(InvalidResponseError, match="no status word"):
        session.unwrap(response)
    assert not session.is_open


def test_unwrap_reply_without_valid_padding_raises():
    session = _open()
    command = session.wrap(0xCA, 0x00, 0x00, b'')
    raw = Cipher(
        algorithms.AES(ENC_KEY), modes.CBC(_command_mac(command))
    ).encryptor()
    response = _mac_reply(raw.update(bytes(32)) + raw.finalize())

    with pytest.raises(InvalidResponseError, match="padding"):
        session.unwrap(response)
    assert not session.is_open


def test_unwrap_reply_with_bytes_after_the_padding_raises():
    session = _open()
    command = session.wrap(0xCA, 0x00, 0x00, b'')
    raw = Cipher(
        algorithms.AES(ENC_KEY), modes.CBC(_command_mac(command))
    ).encryptor()
    block = b'\x90\x00\x80' + bytes(12) + b'\x07'
    response = _mac_reply(raw.update(block) + raw.finalize())

    with pytest.raises(InvalidResponseError, match="padding"):
        session.unwrap(response)
    assert not session.is_open


def test_unwrap_unknown_ins_on_3x_raises_status_word():
    session = _open()
    session.wrap(0xC4, 0x40, 0x00, b'path')
    # What 3.x sends for an unknown INS: encrypted under the pre-command IV.
    response = _card_response(SEED_IV, b'', 0x6D00)

    with pytest.raises(APDUError) as excinfo:
        session.unwrap(response)
    assert excinfo.value.sw == 0x6D00
    command = session.wrap(0xCA, 0x00, 0x00, b'next')
    assert _card_reads(command, response.data[:16]) == b'next'


def test_unwrap_status_only_response_uses_command_iv():
    session = _open()
    command = session.wrap(0xCA, 0x00, 0x00, b'')
    response = _card_response(_command_mac(command), b'', 0x6A84)

    with pytest.raises(APDUError) as excinfo:
        session.unwrap(response)
    assert excinfo.value.sw == 0x6A84


def test_version_and_is_open():
    session = _open()
    assert session.version == SecureChannelVersion.V1
    assert session.is_open is True


def test_wrap_builds_full_apdu_the_card_can_verify():
    session = _open()

    apdu = session.wrap(0xCA, 0x01, 0x02, b'payload')

    header, lc, body = apdu[:4], apdu[4], apdu[5:]
    assert header == bytes([0x80, 0xCA, 0x01, 0x02])
    assert lc == len(body) and lc > 16
    assert _card_reads(apdu, SEED_IV) == b'payload'


def test_wrap_chains_the_iv_from_the_last_response():
    session = _open()
    command = session.wrap(0xCA, 0x00, 0x00, b'')
    response = _card_response(_command_mac(command), b'result')
    session.unwrap(response)

    command = session.wrap(0xCA, 0x00, 0x00, b'next')

    assert _card_reads(command, response.data[:16]) == b'next'


def test_unwrap_returns_data():
    session = _open()
    command = session.wrap(0xCA, 0x00, 0x00, b'')
    response = _card_response(_command_mac(command), b'hello world')

    assert session.unwrap(response) == b'hello world'


def test_unwrap_raises_on_inner_status_word():
    session = _open()
    command = session.wrap(0xCA, 0x00, 0x00, b'')
    response = _card_response(_command_mac(command), b'', 0x6A84)

    with pytest.raises(APDUError) as excinfo:
        session.unwrap(response)
    assert excinfo.value.sw == 0x6A84


def test_unwrap_raises_on_outer_status_word():
    session = _open()

    with pytest.raises(APDUError) as excinfo:
        session.unwrap(APDUResponse(b'', 0x6982))
    assert excinfo.value.sw == 0x6982


@pytest.mark.parametrize('app_version,expected', [
    ((0, 0), SecureChannelVersion.V1),
    ((3, 2), SecureChannelVersion.V1),
    ((3, 99), SecureChannelVersion.V1),
    ((4, 0), SecureChannelVersion.V2),
    ((5, 1), SecureChannelVersion.V2),
])
def test_channel_version(app_version, expected):
    assert channel_version(app_version) == expected


KEY = b'0123456789abcdef'
IV = b'abcdef9876543210'


@pytest.mark.parametrize('data', [
    b'',
    b'a',
    b'short',
    b'exactly16bytes!!',
    b'longer data that is not a multiple of block size',
])
def test_cbc_round_trip(data):
    ciphertext = cbc_encrypt(KEY, IV, data)

    assert len(ciphertext) % 16 == 0
    assert len(ciphertext) > len(data)
    assert cbc_decrypt(KEY, IV, ciphertext) == data


def test_cbc_decrypt_rejects_missing_padding():
    raw = Cipher(algorithms.AES(KEY), modes.CBC(IV)).encryptor()
    ciphertext = raw.update(bytes(16)) + raw.finalize()

    with pytest.raises(ValueError, match='padding'):
        cbc_decrypt(KEY, IV, ciphertext)


@pytest.mark.parametrize('block', [
    b'data\x80' + bytes(10) + b'\x01',
    b'\x80' + bytes(15) + bytes(16),
])
def test_cbc_decrypt_rejects_bytes_that_are_not_iso_padding(block):
    raw = Cipher(algorithms.AES(KEY), modes.CBC(IV)).encryptor()
    ciphertext = raw.update(block) + raw.finalize()

    with pytest.raises(ValueError, match='padding'):
        cbc_decrypt(KEY, IV, ciphertext)


def test_cbc_mac_is_last_cbc_block_with_zero_iv():
    data = bytes(range(48))
    raw = Cipher(algorithms.AES(KEY), modes.CBC(bytes(16))).encryptor()

    assert cbc_mac(KEY, data) == (raw.update(data) + raw.finalize())[-16:]


def test_cbc_mac_rejects_unaligned_data():
    with pytest.raises(ValueError, match='multiple of 16'):
        cbc_mac(KEY, bytes(17))


def test_one_shot_encrypt_card_recovers_plaintext():
    card_key = ec.generate_private_key(ec.SECP256K1())
    card_public_key = card_key.public_key().public_bytes(
        Encoding.X962, PublicFormat.UncompressedPoint)
    plaintext = b'123456' + b'123456789012' + bytes(32)

    data = one_shot_encrypt(card_public_key, plaintext)

    key_length = data[0]
    ephemeral = ec.EllipticCurvePublicKey.from_encoded_point(
        ec.SECP256K1(), data[1:1 + key_length])
    iv = data[1 + key_length:17 + key_length]
    shared_secret = card_key.exchange(ec.ECDH(), ephemeral)
    assert key_length == 65
    assert cbc_decrypt(shared_secret, iv, data[17 + key_length:]) == plaintext
