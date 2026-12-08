import pytest

from keycard.apdu import APDUResponse, command, response_data
from keycard.exceptions import APDUError


def test_command_puts_data_after_its_length():
    assert command(0x80, 0xA4, 0x01, 0x02, b'data') == (
        bytes([0x80, 0xA4, 0x01, 0x02, 4]) + b'data')


def test_command_takes_the_class_it_is_given():
    assert command(0x90, 0xA4, 0x01, 0x02, b'data')[0] == 0x90


def test_command_with_empty_data_writes_lc_zero():
    assert command(0x80, 0xA4, 0x00, 0x00) == bytes([0x80, 0xA4, 0, 0, 0])


def test_command_accepts_255_bytes_of_data():
    data = bytes(255)

    assert command(0x80, 0xA4, 0x00, 0x00, data) == (
        bytes([0x80, 0xA4, 0, 0, 255]) + data)


def test_command_raises_value_error_naming_the_length_for_256_bytes():
    with pytest.raises(ValueError, match='256'):
        command(0x80, 0xA4, 0x00, 0x00, bytes(256))


def test_response_data_returns_the_data_on_success():
    assert response_data(APDUResponse(b'response', 0x9000)) == b'response'


def test_response_data_raises_apdu_error_on_another_status_word():
    with pytest.raises(APDUError) as exc:
        response_data(APDUResponse(b'', 0x6A82))

    assert exc.value.sw == 0x6A82
    assert exc.value.args[0] == 'APDU failed with SW=6A82'


def test_apdu_response_success():
    r = APDUResponse(b'\x01\x02', 0x9000)
    assert r.data == b'\x01\x02'
    assert r.status_word == 0x9000


def test_apdu_response_error_status():
    r = APDUResponse(b'', 0x6A82)
    assert r.status_word == 0x6A82
    assert isinstance(r.status_word, int)


def test_apdu_response_all_status_range():
    for sw in [0x9000, 0x6A80, 0x6A84, 0x6982]:
        r = APDUResponse(b'\x00', sw)
        assert r.status_word == sw
        assert r.data == b'\x00'
