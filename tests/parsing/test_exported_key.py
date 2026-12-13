import pytest

from keycard.constants import KeyExportOption
from keycard.exceptions import InvalidResponseError
from keycard.parsing.exported_key import ExportedKey
from tests.fakes import tlv

PUBLIC_KEY = b'\x04' + b'\x01' * 64
PRIVATE_KEY = b'\x03' * 32
CHAIN_CODE = b'\x02' * 32

PUBLIC = (0x80, PUBLIC_KEY)
PRIVATE = (0x81, PRIVATE_KEY)
CHAIN = (0x82, CHAIN_CODE)

# What applets 3.2 and 4.0.1 send for each export.
LAYOUTS = {
    KeyExportOption.PUBLIC_ONLY: (PUBLIC,),
    KeyExportOption.EXTENDED_PUBLIC: (PUBLIC, CHAIN),
    KeyExportOption.PRIVATE_AND_PUBLIC: (PRIVATE,),
}
OPTIONS = pytest.mark.parametrize(
    'option', list(KeyExportOption), ids=lambda option: option.name)


def export_reply(*elements):
    return tlv(0xA1, b''.join(tlv(tag, value) for tag, value in elements))


def test_parse_public_key():
    key = ExportedKey.parse(
        export_reply(PUBLIC), KeyExportOption.PUBLIC_ONLY)

    assert key == ExportedKey(public_key=PUBLIC_KEY)
    assert not key.is_extended
    assert not key.has_private


def test_parse_extended_public_key():
    key = ExportedKey.parse(
        export_reply(PUBLIC, CHAIN), KeyExportOption.EXTENDED_PUBLIC)

    assert key == ExportedKey(public_key=PUBLIC_KEY, chain_code=CHAIN_CODE)
    assert key.is_extended
    assert not key.has_private


def test_parse_private_key():
    key = ExportedKey.parse(
        export_reply(PRIVATE), KeyExportOption.PRIVATE_AND_PUBLIC)

    assert key == ExportedKey(private_key=PRIVATE_KEY)
    assert not key.is_extended
    assert key.has_private


@OPTIONS
def test_parse_reads_tags_the_export_does_not_guarantee(option):
    key = ExportedKey.parse(export_reply(PUBLIC, PRIVATE, CHAIN), option)

    assert key == ExportedKey(PUBLIC_KEY, PRIVATE_KEY, CHAIN_CODE)


@pytest.mark.parametrize('option, missing', [
    (KeyExportOption.PUBLIC_ONLY, 0x80),
    (KeyExportOption.EXTENDED_PUBLIC, 0x80),
    (KeyExportOption.EXTENDED_PUBLIC, 0x82),
    (KeyExportOption.PRIVATE_AND_PUBLIC, 0x81),
], ids=[
    'public-public_key', 'extended-public_key', 'extended-chain_code',
    'private-private_key',
])
def test_parse_refuses_a_reply_without_a_guaranteed_tag(option, missing):
    reply = export_reply(
        *(element for element in LAYOUTS[option] if element[0] != missing))

    with pytest.raises(
            InvalidResponseError,
            match=f'No tag 0x{missing:02X} in template 0xA1'):
        ExportedKey.parse(reply, option)


@OPTIONS
def test_parse_refuses_an_empty_template(option):
    with pytest.raises(InvalidResponseError, match='No tag 0x8'):
        ExportedKey.parse(tlv(0xA1, b''), option)


@pytest.mark.parametrize('option, tag, length', [
    pytest.param(
        option, tag, len(value) + change,
        id=f'{option.name}-0x{tag:02X}-{len(value) + change}')
    for option, layout in LAYOUTS.items()
    for tag, value in layout
    for change in (-1, 1)
])
def test_parse_refuses_a_guaranteed_tag_of_another_length(
        option, tag, length):
    reply = export_reply(*(
        (t, bytes(length) if t == tag else value)
        for t, value in LAYOUTS[option]))

    with pytest.raises(
            InvalidResponseError,
            match=f'Tag 0x{tag:02X} in template 0xA1 is {length} bytes'):
        ExportedKey.parse(reply, option)


@pytest.mark.parametrize('option, tag, length', [
    (KeyExportOption.PUBLIC_ONLY, 0x81, 31),
    (KeyExportOption.PUBLIC_ONLY, 0x82, 33),
    (KeyExportOption.PRIVATE_AND_PUBLIC, 0x80, 64),
    (KeyExportOption.PRIVATE_AND_PUBLIC, 0x82, 31),
    (KeyExportOption.EXTENDED_PUBLIC, 0x81, 33),
], ids=[
    'public-private_key', 'public-chain_code', 'private-public_key',
    'private-chain_code', 'extended-private_key',
])
def test_parse_refuses_an_extra_tag_of_another_length(option, tag, length):
    reply = export_reply(*LAYOUTS[option], (tag, bytes(length)))

    with pytest.raises(
            InvalidResponseError,
            match=f'Tag 0x{tag:02X} in template 0xA1 is {length} bytes'):
        ExportedKey.parse(reply, option)


@pytest.mark.parametrize('reply, match', [
    (b'', 'No template 0xA1 in reply'),
    (tlv(0xA0, tlv(0x80, PUBLIC_KEY)), 'No template 0xA1 in reply'),
    (b'\xA1\x05\x80', 'Malformed TLV'),
], ids=['empty', 'other template', 'bad tlv'])
def test_parse_refuses_a_malformed_reply(reply, match):
    with pytest.raises(InvalidResponseError, match=match):
        ExportedKey.parse(reply, KeyExportOption.PUBLIC_ONLY)
