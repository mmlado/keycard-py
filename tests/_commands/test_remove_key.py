from keycard import constants
from keycard._commands.remove_key import remove_key


def test_remove_key_calls_send_secure_apdu_with_correct_ins(card):
    remove_key(card)
    card.send_secure_apdu.assert_called_once_with(
        ins=constants.INS_REMOVE_KEY)


def test_remove_key_returns_none(card):
    result = remove_key(card)
    assert result is None
