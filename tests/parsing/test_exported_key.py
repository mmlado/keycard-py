import pytest

from keycard.exceptions import InvalidResponseError
from keycard.parsing.exported_key import ExportedKey
from tests.fakes import tlv

PUBLIC_KEY = b'\x04' + b'\x01' * 64
PRIVATE_KEY = b'\x03' * 32
CHAIN_CODE = b'\x02' * 32


def test_parse_public_key():
    key = ExportedKey.parse(tlv(0xA1, tlv(0x80, PUBLIC_KEY)))

    assert key == ExportedKey(public_key=PUBLIC_KEY)
    assert not key.is_extended
    assert not key.has_private


def test_parse_every_field():
    key = ExportedKey.parse(tlv(0xA1, tlv(0x80, PUBLIC_KEY) + tlv(
        0x81, PRIVATE_KEY) + tlv(0x82, CHAIN_CODE)))

    assert key == ExportedKey(PUBLIC_KEY, PRIVATE_KEY, CHAIN_CODE)
    assert key.is_extended
    assert key.has_private


@pytest.mark.parametrize('reply, match', [
    (b'', 'No template 0xA1 in reply'),
    (tlv(0xA0, tlv(0x80, PUBLIC_KEY)), 'No template 0xA1 in reply'),
    (b'\xA1\x05\x80', 'Malformed TLV'),
], ids=['empty', 'other template', 'bad tlv'])
def test_parse_refuses_a_malformed_reply(reply, match):
    with pytest.raises(InvalidResponseError, match=match):
        ExportedKey.parse(reply)
