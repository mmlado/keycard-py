import pytest
from keycard.card_state import CardState
from keycard._preconditions import Need, check, requires
from keycard.exceptions import (
    InvalidStateError,
    NotInitializedError,
    NotSelectedError,
    PINNotVerifiedError,
    SecureChannelNotOpenError,
    UnsupportedByAppletError,
)

from tests.states import card_state

NOT_SELECTED = 'Card Selection must be satisfied.'
NOT_INITIALIZED = 'Card Initialization must be satisfied.'
NO_CHANNEL = 'Secure Channel must be satisfied.'
NO_PIN = 'PIN verification must be satisfied.'
LOST = (
    'Secure channel lost: select the applet or open the secure channel '
    'again first')


class DummyCard:
    def __init__(self, state):
        self._state = state

    @property
    def state(self):
        return self._state


def command(*needs):
    @requires(*needs)
    def do_something(card, x=1, y=2):
        return x + y
    return do_something


def unselected():
    return CardState()


def channel_closed():
    return card_state(channel=False, pin=False)


def pin_rejected():
    state = card_state(pin=False)
    state.pin_rejected(2)
    return state


def uninitialized_with_channel():
    return card_state(initialized=False, pin=False)


def uninitialized_with_pin():
    return card_state(initialized=False)


def channel_lost():
    state = card_state(pin=False)
    assert state.session is not None
    state.session.close()
    return state


@pytest.mark.parametrize('need, state', [
    (Need.SELECTED, card_state(channel=False, pin=False)),
    (Need.INITIALIZED, card_state(channel=False, pin=False)),
    (Need.SECURE_CHANNEL, card_state(pin=False)),
    (Need.PIN_VERIFIED, card_state()),
    (Need.SECURE_CHANNEL_V1, card_state(version=(3, 2))),
    (Need.SECURE_CHANNEL_V1, unselected()),
    (Need.APPLET_4, card_state(version=(4, 0))),
    (Need.APPLET_4, card_state(version=(4, 1))),
    (Need.SECURE_CHANNEL_NOT_LOST, card_state()),
    (Need.SECURE_CHANNEL_NOT_LOST, channel_closed()),
])
def test_need_passes(need, state):
    assert command(need)(DummyCard(state), 3, y=4) == 7
    check(state, need)


@pytest.mark.parametrize('need, state, message', [
    (Need.SELECTED, unselected(), NOT_SELECTED),
    (Need.INITIALIZED, unselected(), NOT_INITIALIZED),
    (Need.INITIALIZED, card_state(initialized=False), NOT_INITIALIZED),
    (Need.SECURE_CHANNEL, channel_closed(), NO_CHANNEL),
    (Need.PIN_VERIFIED, channel_closed(), NO_PIN),
    (Need.PIN_VERIFIED, pin_rejected(), NO_PIN),
    (Need.SECURE_CHANNEL, uninitialized_with_channel(), NOT_INITIALIZED),
    (Need.PIN_VERIFIED, uninitialized_with_pin(), NOT_INITIALIZED),
    (Need.SECURE_CHANNEL_NOT_LOST, channel_lost(), LOST),
])
def test_need_fails(need, state, message):
    with pytest.raises(InvalidStateError) as exc:
        command(need)(DummyCard(state))
    assert str(exc.value) == message
    with pytest.raises(InvalidStateError) as exc:
        check(state, need)
    assert str(exc.value) == message


@pytest.mark.parametrize('need, state, error', [
    (Need.SELECTED, unselected(), NotSelectedError),
    (Need.INITIALIZED, card_state(initialized=False), NotInitializedError),
    (Need.SECURE_CHANNEL, channel_closed(), SecureChannelNotOpenError),
    (Need.PIN_VERIFIED, pin_rejected(), PINNotVerifiedError),
    (Need.SECURE_CHANNEL_V1, card_state(version=(4, 0)),
     UnsupportedByAppletError),
    (Need.APPLET_4, card_state(version=(3, 2)), UnsupportedByAppletError),
    (Need.SECURE_CHANNEL_NOT_LOST, channel_lost(), InvalidStateError),
])
def test_need_raises_its_own_error(need, state, error):
    with pytest.raises(error) as exc:
        check(state, need)
    assert type(exc.value) is error
    with pytest.raises(InvalidStateError):
        command(need)(DummyCard(state))


def test_secure_channel_v1_fails_on_v2_card():
    state = card_state(version=(4, 0))
    with pytest.raises(InvalidStateError) as exc:
        command(Need.SECURE_CHANNEL_V1)(DummyCard(state))
    assert str(exc.value) == 'do_something requires Secure Channel V1'
    with pytest.raises(InvalidStateError) as exc:
        check(state, Need.SECURE_CHANNEL_V1, 'PIN-less signing')
    assert str(exc.value) == 'PIN-less signing requires Secure Channel V1'


@pytest.mark.parametrize('state', [card_state(version=(3, 2)), unselected()])
def test_applet_4_fails_before_applet_4(state):
    with pytest.raises(InvalidStateError) as exc:
        command(Need.APPLET_4)(DummyCard(state))
    assert str(exc.value) == 'do_something needs applet 4.0 or later'
    with pytest.raises(InvalidStateError) as exc:
        check(state, Need.APPLET_4, 'ecdh')
    assert str(exc.value) == 'ecdh needs applet 4.0 or later'


def test_needs_checked_in_declared_order():
    state = unselected()
    with pytest.raises(InvalidStateError, match=NOT_SELECTED):
        command(Need.SELECTED, Need.INITIALIZED)(DummyCard(state))
    with pytest.raises(InvalidStateError, match=NOT_INITIALIZED):
        command(Need.INITIALIZED, Need.SELECTED)(DummyCard(state))


def test_secure_channel_v1_checked_first():
    state = card_state(version=(4, 0), channel=False, pin=False)
    with pytest.raises(InvalidStateError, match='Secure Channel V1'):
        command(Need.PIN_VERIFIED, Need.SECURE_CHANNEL_V1)(DummyCard(state))


def test_command_not_run_when_need_fails():
    calls = []

    @requires(Need.SELECTED)
    def do_something(card):
        calls.append(card)

    with pytest.raises(InvalidStateError):
        do_something(DummyCard(unselected()))
    assert calls == []


def test_requires_keeps_name_and_doc():
    @requires(Need.SELECTED)
    def do_something(card):
        '''Does something.'''

    assert do_something.__name__ == 'do_something'
    assert do_something.__doc__ == 'Does something.'
