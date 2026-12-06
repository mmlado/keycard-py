import pytest

from keycard import commands
from keycard.constants import DerivationOption, PinType
from keycard.exceptions import APDUError, UnsupportedByAppletError

from tests.states import card_state


@pytest.mark.parametrize('call', [
    lambda card: commands.derive_key(card, "m/44'"),
    lambda card: commands.pair(card, bytes(32)),
    lambda card: commands.unpair(card, 0),
    lambda card: commands.set_pinless_path(card, "m/44'"),
    lambda card: commands.mutually_authenticate(card),
    lambda card: commands.change_secret(card, bytes(32), PinType.PAIRING),
    lambda card: commands.get_status(card, key_path=True),
    lambda card: commands.sign(card, bytes(32), DerivationOption.PINLESS),
    lambda card: commands.sign(
        card, bytes(32), DerivationOption.DERIVE_AND_MAKE_CURRENT,
        derivation_path="m/44'"),
    lambda card: commands.export_key(
        card, DerivationOption.DERIVE, True, "m/44'", make_current=True),
    lambda card: commands.export_key(
        card, DerivationOption.DERIVE_AND_MAKE_CURRENT, True, "m/44'"),
], ids=[
    'derive_key', 'pair', 'unpair', 'set_pinless_path',
    'mutually_authenticate', 'change_secret-pairing', 'get_status-key_path',
    'sign-pinless', 'sign-derive_and_make_current',
    'export_key-make_current', 'export_key-derive_and_make_current',
])
@pytest.mark.parametrize('state', [
    lambda: card_state(version=(4, 0)),
    lambda: card_state(version=(4, 0), pin=False),
    lambda: card_state(version=(4, 0), channel=False, pin=False),
    lambda: card_state(version=(4, 0), initialized=False),
], ids=['ready', 'pin-not-verified', 'channel-closed', 'not-initialized'])
def test_secure_channel_v1_calls_refused_on_v2_without_sending(
    card, call, state
):
    card.state = state()

    with pytest.raises(UnsupportedByAppletError, match='Secure Channel V1'):
        call(card)

    card.send_apdu.assert_not_called()
    card.send_secure_apdu.assert_not_called()
    card.send_raw_apdu.assert_not_called()


@pytest.mark.parametrize('call', [
    lambda card: commands.change_secret(card, '123456', PinType.USER),
    lambda card: commands.get_status(card),
    lambda card: commands.export_key(
        card, DerivationOption.DERIVE, True, "m/44'"),
], ids=['change_secret-pin', 'get_status', 'export_key'])
def test_other_options_reach_a_v2_card(card, call):
    card.state = card_state(version=(4, 0))
    card.send_secure_apdu.side_effect = APDUError(0x6A80)

    with pytest.raises(APDUError):
        call(card)

    card.send_secure_apdu.assert_called_once()
