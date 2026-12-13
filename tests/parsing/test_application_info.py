import pytest
from keycard.exceptions import InvalidResponseError
from keycard.parsing.application_info import ApplicationInfo
from keycard.parsing.capabilities import Capabilities
from tests.fakes import tlv

VALID_POINT = bytes.fromhex(
    '0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798'
    '483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8')
NOT_A_POINT = b'\x04' + bytes(64)


def test_parse_simple_pubkey():
    info = ApplicationInfo.parse(tlv(0x80, VALID_POINT))

    assert info.ecc_public_key == VALID_POINT
    assert info.capabilities == (
        Capabilities.CREDENTIALS_MANAGEMENT | Capabilities.SECURE_CHANNEL)
    assert info.instance_uid is None
    assert info.key_uid is None
    assert info.version_major == 0
    assert info.version_minor == 0


def test_str_method():
    info = ApplicationInfo(
        capabilities=Capabilities(7),
        ecc_public_key=b'\x01\x02',
        instance_uid=b'\xAA\xBB',
        key_uid=b'\xCC\xDD',
        version_major=2,
        version_minor=5,
    )
    s = str(info)

    assert '2.5' in s
    assert 'aabb' in s
    assert 'ccdd' in s
    assert '0102' in s
    assert 'KEY_MANAGEMENT' in s


def test_parse_template():
    data = tlv(0xA4, (
        tlv(0x8F, b'\xAA\xBB') + tlv(0x80, VALID_POINT)
        + tlv(0x8E, b'\xCC\xDD') + tlv(0x8D, b'\x07')
        + tlv(0x02, b'\x02\x05')))

    info = ApplicationInfo.parse(data)

    assert info.instance_uid == b'\xAA\xBB'
    assert info.ecc_public_key == VALID_POINT
    assert info.key_uid == b'\xCC\xDD'
    assert info.capabilities == Capabilities(7)
    assert info.version_major == 2
    assert info.version_minor == 5


def test_parse_template_missing_a4():
    with pytest.raises(InvalidResponseError):
        ApplicationInfo.parse(tlv(0x8F, b'\xAA\xBB'))


def test_parse_template_missing_fields():
    with pytest.raises(InvalidResponseError, match='version'):
        ApplicationInfo.parse(tlv(0xA4, b''))


def test_parse_pubkey_empty():
    info = ApplicationInfo.parse(tlv(0x80, b''))

    assert info.ecc_public_key == b''
    assert info.capabilities == Capabilities.CREDENTIALS_MANAGEMENT
    assert info.instance_uid is None
    assert info.key_uid is None
    assert info.version_major == 0
    assert info.version_minor == 0


@pytest.mark.parametrize('answer', [
    b'',
    b'\x80',
    b'\x80\x41' + VALID_POINT[:10],
    b'\xA4\x05\x01',
    tlv(0x8F, b'\xAA') + tlv(0x80, VALID_POINT),
], ids=['empty', 'bare tag', 'truncated key', 'not TLV', 'key after a tag'])
def test_parse_refuses_a_malformed_reply(answer):
    with pytest.raises(InvalidResponseError):
        ApplicationInfo.parse(answer)


def test_parse_reads_the_template_before_a_bare_key():
    data = tlv(0xA4, tlv(0x02, b'\x03\x02')) + tlv(0x80, VALID_POINT)

    info = ApplicationInfo.parse(data)

    assert info.version_major == 3
    assert info.version_minor == 2
    assert info.ecc_public_key is None


def test_is_initialized_property():
    info = ApplicationInfo(
        capabilities=Capabilities.CREDENTIALS_MANAGEMENT,
        ecc_public_key=None,
        instance_uid=None,
        key_uid=None,
        version_major=0,
        version_minor=0,
    )
    assert not info.is_initialized

    info.key_uid = b'\x01'
    assert info.is_initialized


# 3.2, initialized
SELECT_3_2 = bytes.fromhex(
    'a4618f10f19d991c5540034e2d8a81f7ca96cadb804104b0a7f30c7daa9ef25cfd57b290'
    'd0746c7bfa6b8cfc7ca3e8b936f0b6582a62de669543254a66160d63a55389aa02b4b6db'
    '89284dfda5eda9abb999355e8aa1b0020203020201098e008d011f'
)
KEY_3_2 = bytes.fromhex(
    '04b0a7f30c7daa9ef25cfd57b290d0746c7bfa6b8cfc7ca3e8b936f0b6582a62de'
    '669543254a66160d63a55389aa02b4b6db89284dfda5eda9abb999355e8aa1b0')
# 4.0, initialized, key loaded
SELECT_4_0 = bytes.fromhex(
    'a48190020204008c01138e2032247859e85d192f8d6e57dc3bc238ace85cb96791e8b9ab'
    'c29643df7090c03f8d011f8a620257dad49497614a19a1dc8c53f0c0425dd6710ad4369a'
    '0a684041daedde1ae621abf896e3cd17472c32130e35326d71a0f79cae919333ea976aaa'
    '5914ef61f89d72341acc765027986fd415e5989eed49ad793e1c9e35e831aa4c5605da88'
    '17b801'
)
# 4.0, not initialized
SELECT_4_0_NEW = bytes.fromhex(
    'a470020204008c01008e008d011f8a6203523625c538127544f03b29754a106a88e0b6ee'
    'bb3a5d5a368b552960077c0a2d03318828db8d004431d99ea7dd2efe9bfd421983415c8e'
    '9c6f3ecd388bf317bd00c6bf5aba9c7a2d4e38432d442a5080c96c1210293883aef28e50'
    '3e78202b7d01'
)
# 4.0 as tagged, not initialized, from keycard-qt's tests
SELECT_4_0_SHORT = bytes.fromhex(
    'a46f020204008c01008e008d011f8a62023be4f2475e9feee93f5afdb8e1e2f0b83be5e1'
    '845ac2e5d08ec6f5e7c74d361e99fe9ff3ca18d63e51a27b673cc73c0c22efbb30975e5d'
    '00e229040291b5c45b4cb9c669dae88f15fbfaaa3d2f63543479673c4d3636f7584996d7'
    'd2c2e189e100'
)

both_forms = pytest.mark.parametrize(
    'answer', [SELECT_4_0, SELECT_4_0_NEW], ids=['long form', 'short form'])


def declared_short(answer: bytes, by: int) -> bytes:
    index = 2 if answer[1] == 0x81 else 1
    return answer[:index] + bytes([answer[index] - by]) + answer[index + 1:]


def test_parse_3_2_select():
    info = ApplicationInfo.parse(SELECT_3_2)

    assert (info.version_major, info.version_minor) == (3, 2)
    assert info.instance_uid == bytes.fromhex(
        'f19d991c5540034e2d8a81f7ca96cadb')
    assert info.ecc_public_key == KEY_3_2
    assert info.free_pairing_slots == 9
    assert info.key_uid == b''
    assert info.status is None
    assert info.identity_certificate is None
    assert info.pin_retries is None
    assert info.is_initialized


@pytest.mark.parametrize('answer', [
    b'\x80\x41' + NOT_A_POINT,
    b'\x80\x04\x01\x02\x03\x04',
    SELECT_3_2.replace(KEY_3_2, NOT_A_POINT),
], ids=['not initialized', 'not initialized, 4 bytes', 'initialized'])
def test_parse_refuses_a_public_key_that_is_not_a_point(answer):
    with pytest.raises(InvalidResponseError, match='not a valid point'):
        ApplicationInfo.parse(answer)


def test_parse_accepts_an_empty_public_key_in_the_template():
    inner = bytes.fromhex('020203028000')

    info = ApplicationInfo.parse(bytes([0xA4, len(inner)]) + inner)

    assert info.ecc_public_key == b''


def test_parse_4_0_select():
    info = ApplicationInfo.parse(SELECT_4_0)

    assert (info.version_major, info.version_minor) == (4, 0)
    assert info.instance_uid is None
    assert info.ecc_public_key is None
    assert info.free_pairing_slots is None
    assert len(info.key_uid) == 32
    assert info.status == 0x13
    assert info.is_initialized
    assert info.pin_retries == 3
    assert not info.is_lee_mode
    assert len(info.identity_certificate) == 98
    assert info.capabilities & Capabilities.FACTORY_RESET


def test_parse_4_0_select_not_initialized():
    info = ApplicationInfo.parse(SELECT_4_0_NEW)

    assert info.status == 0x00
    assert not info.is_initialized
    assert info.key_uid == b''
    assert len(info.identity_certificate) == 98


@both_forms
@pytest.mark.parametrize('last', [0x00, 0x01])
def test_parse_4_0_select_template_one_byte_short(answer, last):
    answer = answer[:-1] + bytes([last])

    info = ApplicationInfo.parse(declared_short(answer, 1))

    assert info.identity_certificate == answer[-98:]
    assert info == ApplicationInfo.parse(answer)


def test_parse_4_0_select_from_card_with_short_template():
    info = ApplicationInfo.parse(SELECT_4_0_SHORT)

    assert (info.version_major, info.version_minor) == (4, 0)
    assert not info.is_initialized
    assert info.identity_certificate == SELECT_4_0_SHORT[-98:]


@both_forms
@pytest.mark.parametrize('tail', [b'\x00\x00', b'\x01\x01'])
def test_parse_4_0_select_template_two_bytes_short(answer, tail):
    answer = answer[:-2] + tail

    with pytest.raises(InvalidResponseError):
        ApplicationInfo.parse(declared_short(answer, 2))


@both_forms
def test_parse_4_0_select_truncated(answer):
    with pytest.raises(InvalidResponseError):
        ApplicationInfo.parse(answer[:-1])


def test_lee_mode_from_status():
    info = ApplicationInfo(
        capabilities=None, ecc_public_key=None, instance_uid=None,
        key_uid=None, version_major=4, version_minor=0, status=0x33)

    assert info.is_lee_mode
    assert info.pin_retries == 3
