import pytest

from keycard.exceptions import InvalidResponseError
from keycard.parsing import tlv


def test_template_refuses_an_unsupported_length():
    data = bytes([0x01, 0x85, 0, 0, 0, 0, 0])
    with pytest.raises(InvalidResponseError):
        tlv.Template(data)


def test_template_refuses_a_length_past_the_end():
    data = bytes([0x01, 0x82, 0x01])
    with pytest.raises(InvalidResponseError):
        tlv.Template(data)


def test_template_does_not_read_into_a_constructed_value():
    data = bytes([0xA1, 0x03, 0x80, 0x01, 0xAA])
    template = tlv.Template(data)
    assert template.require(0xA1) == b'\x80\x01\xAA'
    assert template.get(0x80) is None


def test_template_reads_a_single_tag():
    data = bytes([0x01, 0x03, ord('a'), ord('b'), ord('c')])
    assert tlv.Template(data).require(0x01) == b'abc'


def test_template_reads_several_tags():
    data = bytes([
        0x01, 0x02, ord('h'), ord('i'),
        0x02, 0x01, ord('x')])
    template = tlv.Template(data)
    assert template.require(0x01) == b'hi'
    assert template.require(0x02) == b'x'


def test_template_reads_a_repeated_tag():
    data = bytes([
        0x01, 0x01, ord('a'),
        0x01, 0x02, ord('b'), ord('c')
    ])
    assert tlv.Template(data).all(0x01) == [b'a', b'bc']


def test_template_reads_a_long_length():
    data = bytes([0x10, 0x82, 0x01, 0x01]) + b'a' * 257
    assert tlv.Template(data).require(0x10) == b'a' * 257


def test_template_refuses_an_incomplete_value():
    data = bytes([0x01, 0x05, ord('a'), ord('b'), ord('c')])
    with pytest.raises(InvalidResponseError):
        tlv.Template(data)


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
