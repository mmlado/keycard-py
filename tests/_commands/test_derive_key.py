import pytest

from keycard._commands.derive_key import derive_key
from keycard.constants import INS_DERIVE_KEY, DerivationSource
from keycard.exceptions import UnsupportedByAppletError
from keycard.parsing.keypath import KeyPath

from tests.states import card_state


def test_derive_key_valid_master(card):
    key_path = KeyPath("m/44'/60'/0'/0/0")
    derive_key(card, key_path.to_string())

    card.send_secure_apdu.assert_called_once_with(
        ins=INS_DERIVE_KEY,
        p1=DerivationSource.MASTER,
        data=key_path.data
    )


def test_derive_key_m_selects_the_master_key(card):
    derive_key(card, 'm')

    card.send_secure_apdu.assert_called_once_with(
        ins=INS_DERIVE_KEY,
        p1=DerivationSource.MASTER,
        data=b''
    )


def test_derive_key_refused_on_v2_without_sending(card):
    card.state = card_state(version=(4, 0))

    with pytest.raises(UnsupportedByAppletError, match='Secure Channel V1'):
        derive_key(card, "m/44'")

    card.send_secure_apdu.assert_not_called()
