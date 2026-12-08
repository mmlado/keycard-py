import pytest

from keycard.exceptions import InvalidResponseError
from keycard.parsing.application_status import ApplicationStatus


def test_parse():
    status = ApplicationStatus.parse(bytes.fromhex('A309020103020102010101'))

    assert status == ApplicationStatus(
        pin_retry_count=3, puk_retry_count=2, has_master_key=True)


@pytest.mark.parametrize('flag, expected', [('FF', True), ('00', False)])
def test_parse_tells_whether_a_key_is_loaded(flag, expected):
    status = ApplicationStatus.parse(
        bytes.fromhex('A3090201030201050101' + flag))

    assert status.has_master_key is expected


@pytest.mark.parametrize('reply, match', [
    ('8001 00', 'No template 0xA3 in reply'),
    ('A306 020103 010100', 'has 1 tries counts, not 2'),
    ('A30C 020103 020105 020101 010100', 'has 3 tries counts, not 2'),
    ('A30A 020103 02020005 010100', 'Tag 0x02 in template 0xA3 is 2 bytes'),
    ('A306 020103 020105', 'No tag 0x01 in template 0xA3'),
    ('A30A 020103 020105 01020000', 'Tag 0x01 in template 0xA3 is 2 bytes'),
    ('A309 0201', 'Malformed TLV'),
], ids=[
    'no template', 'one count', 'three counts', 'long count', 'no flag',
    'long flag', 'bad tlv',
])
def test_parse_refuses_a_malformed_reply(reply, match):
    with pytest.raises(InvalidResponseError, match=match):
        ApplicationStatus.parse(bytes.fromhex(reply.replace(' ', '')))
