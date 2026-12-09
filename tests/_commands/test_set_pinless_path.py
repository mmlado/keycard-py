import pytest

from keycard._commands.set_pinless_path import set_pinless_path
from keycard.constants import INS_SET_PINLESS_PATH
from keycard.parsing.keypath import KeyPath


def test_set_pinless_path(card):
    path = "m/44'/60'/0'/0/0"
    expected_data = KeyPath(path).data

    set_pinless_path(card, path)

    card.send_secure_apdu.assert_called_once_with(
        ins=INS_SET_PINLESS_PATH,
        data=expected_data
    )


def test_set_pinless_path_empty(card):
    set_pinless_path(card, "")

    card.send_secure_apdu.assert_called_once_with(
        ins=INS_SET_PINLESS_PATH,
        data=b""
    )


@pytest.mark.parametrize('path', ['./5', '../5', '5'])
def test_set_pinless_path_starts_at_master(card, path):
    with pytest.raises(ValueError, match='start at m'):
        set_pinless_path(card, path)

    card.send_secure_apdu.assert_not_called()
