import pytest

from keycard.exceptions import InvalidResponseError
from keycard.parsing.lee_keys import LeeKeys
from tests.fakes import tlv

ASK, NSK, VSK_D, VSK_Z = (bytes([i]) * 32 for i in range(1, 5))


def lee_reply(*elements):
    return tlv(0xA1, b''.join(tlv(tag, value) for tag, value in elements))


def test_parse():
    reply = lee_reply((0x84, ASK), (0x83, NSK), (0x85, VSK_D), (0x86, VSK_Z))

    assert LeeKeys.parse(reply) == LeeKeys(ASK, NSK, VSK_D, VSK_Z)


@pytest.mark.parametrize('reply, match', [
    (tlv(0x80, b'\x00'), 'No template 0xA1 in reply'),
    (lee_reply((0x84, ASK), (0x83, NSK), (0x85, VSK_D)),
     'No tag 0x86 in template 0xA1'),
    (lee_reply((0x84, ASK), (0x83, NSK), (0x85, VSK_D), (0x86, VSK_Z[1:])),
     'Tag 0x86 in template 0xA1 is 31 bytes, not 32'),
    (b'\xA1\x05\x84', 'Malformed TLV'),
], ids=['no template', 'missing key', 'short key', 'bad tlv'])
def test_parse_refuses_a_malformed_reply(reply, match):
    with pytest.raises(InvalidResponseError, match=match):
        LeeKeys.parse(reply)
