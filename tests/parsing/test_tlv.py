import pytest

from keycard.exceptions import InvalidResponseError
from keycard.parsing import tlv


def test_parse_tlv_unsupported_length():
    data = bytes([0x01, 0x85, 0, 0, 0, 0, 0])
    with pytest.raises(InvalidResponseError):
        tlv.parse_tlv(data)


def test_parse_tlv_length_exceeds_buffer():
    data = bytes([0x01, 0x82, 0x01])
    with pytest.raises(InvalidResponseError):
        tlv.parse_tlv(data)


def test_parse_tlv_constructed_not_descended():
    data = bytes([0xA1, 0x03, 0x80, 0x01, 0xAA])
    result = tlv.parse_tlv(data)
    assert result[0xA1][0] == b'\x80\x01\xAA'


def test_parse_tlv_single():
    data = bytes([0x01, 0x03, ord('a'), ord('b'), ord('c')])
    result = tlv.parse_tlv(data)
    assert 0x01 in result
    assert result[0x01][0] == b'abc'


def test_parse_tlv_multiple_tags():
    data = bytes([
        0x01, 0x02, ord('h'), ord('i'),
        0x02, 0x01, ord('x')])
    result = tlv.parse_tlv(data)
    assert result[0x01][0] == b'hi'
    assert result[0x02][0] == b'x'


def test_parse_tlv_repeated_tag():
    data = bytes([
        0x01, 0x01, ord('a'),
        0x01, 0x02, ord('b'), ord('c')
    ])
    result = tlv.parse_tlv(data)
    assert result[0x01][0] == b'a'
    assert result[0x01][1] == b'bc'


def test_parse_tlv_long_length():
    data = bytes([0x10, 0x82, 0x01, 0x01]) + b'a' * 257
    result = tlv.parse_tlv(data)
    assert result[0x10][0] == b'a' * 257


def test_parse_tlv_incomplete_value():
    data = bytes([0x01, 0x05, ord('a'), ord('b'), ord('c')])
    with pytest.raises(InvalidResponseError):
        tlv.parse_tlv(data)


REPLY = bytes.fromhex('A1 09 80 02 0102 80 01 03 81 00'.replace(' ', ''))


def test_template_reads_the_first_value_of_a_tag():
    template = tlv.Template(REPLY).template(0xA1)

    assert template.require(0x80) == b'\x01\x02'
    assert template.get(0x80, length=2) == b'\x01\x02'
    assert template.all(0x80) == [b'\x01\x02', b'\x03']


def test_template_get_gives_none_for_a_missing_tag():
    assert tlv.Template(REPLY).template(0xA1).get(0x82) is None


def test_template_reads_an_empty_value():
    assert tlv.Template(REPLY).template(0xA1).require(0x81) == b''


def test_template_refuses_a_missing_template():
    with pytest.raises(
            InvalidResponseError, match='No template 0xA0 in reply'):
        tlv.Template(REPLY).template(0xA0)


def test_template_refuses_a_missing_tag():
    with pytest.raises(
            InvalidResponseError, match='No tag 0x82 in template 0xA1'):
        tlv.Template(REPLY).template(0xA1).require(0x82)


@pytest.mark.parametrize('read', [
    lambda template: template.get(0x80, length=3),
    lambda template: template.require(0x80, length=3),
    lambda template: template.all(0x80, length=2),
], ids=['get', 'require', 'all'])
def test_template_refuses_a_wrong_length(read):
    template = tlv.Template(REPLY).template(0xA1)

    with pytest.raises(
            InvalidResponseError,
            match='Tag 0x80 in template 0xA1 is [12] bytes, not [23]'):
        read(template)


def test_template_refuses_malformed_tlv():
    with pytest.raises(InvalidResponseError, match='Malformed TLV'):
        tlv.Template(bytes([0xA1, 0x05, 0x80])).template(0xA1)
