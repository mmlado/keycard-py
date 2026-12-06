import pytest

from keycard.commands.get_status import get_status


def test_get_application_status(card):
    card.send_secure_apdu.return_value = bytes.fromhex(
        'A309020103020102010101')

    result = get_status(card)

    assert result['pin_retry_count'] == 3
    assert result['puk_retry_count'] == 2
    assert result['has_master_key'] is True
    assert 'initialized' not in result


@pytest.mark.parametrize('boolean,expected', [('FF', True), ('00', False)])
def test_status_tells_whether_a_key_is_loaded(card, boolean, expected):
    card.send_secure_apdu.return_value = bytes.fromhex(
        'A3090201030201050101' + boolean)

    assert get_status(card)['has_master_key'] is expected


def test_get_key_path_status(card):
    key_path = [0x8000002C, 0x8000003C]

    card.send_secure_apdu.return_value = b''.join(
        i.to_bytes(4, 'big') for i in key_path
    )

    result = get_status(card, key_path=True)

    assert result == key_path
