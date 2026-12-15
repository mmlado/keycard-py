import pytest

from keycard import CardState
from keycard.pairing import Pairing

from tests.states import (
    CARD_PUBLIC_KEY,
    application_info,
    card_state,
    open_session,
)

PAIRING = Pairing(1, bytes(32))
OTHER_PAIRING = Pairing(2, b'\x01' * 32)
SESSION = open_session()
OTHER_SESSION = open_session()


def fields(state):
    return {
        'application_info': state.application_info,
        'session': state.session,
        'is_secure_channel_lost': state.is_secure_channel_lost,
        'is_pin_verified': state.is_pin_verified,
        'pin_tries_left': state.pin_tries_left,
        'puk_tries_left': state.puk_tries_left,
        'is_initialized': state.is_initialized,
        'pairing': state.pairing,
        'is_lee_mode': state.is_lee_mode,
    }


def verified_state():
    state = CardState()
    state.selected(application_info((4, 0), initialized=True))
    state.key_loaded(is_lee_seed=True)
    state.channel_opened(SESSION)
    state.paired(PAIRING)
    state.puk_rejected(4)
    state.pin_verified()
    return state


def rejected_state():
    state = CardState()
    state.selected(application_info(initialized=False))
    state.channel_opened(SESSION)
    state.paired(PAIRING)
    state.puk_rejected(4)
    state.pin_rejected(2)
    return state


def lost_state():
    state = verified_state()
    state.channel_opening()
    state.channel_open_failed()
    return state


SELECTED_INFO = application_info((4, 0), initialized=True)
LEE_INFO = application_info((4, 0), initialized=True, status=0x33)

EVENTS = [
    ('select', lambda s: s.selected(SELECTED_INFO), {
        'application_info': SELECTED_INFO,
        'session': None,
        'is_secure_channel_lost': False,
        'is_pin_verified': False,
        'pin_tries_left': None,
        'puk_tries_left': None,
        'is_initialized': True,
        'is_lee_mode': False,
    }),
    ('select_lee_mode', lambda s: s.selected(LEE_INFO), {
        'application_info': LEE_INFO,
        'session': None,
        'is_secure_channel_lost': False,
        'is_pin_verified': False,
        'pin_tries_left': None,
        'puk_tries_left': None,
        'is_initialized': True,
        'is_lee_mode': True,
    }),
    ('selecting', lambda s: s.selecting(), {
        'session': None,
        'is_secure_channel_lost': True,
    }),
    ('init', lambda s: s.initialized(), {'is_initialized': True}),
    ('channel_opening', lambda s: s.channel_opening(), {
        'session': None,
        'is_secure_channel_lost': True,
    }),
    ('channel_opened', lambda s: s.channel_opened(OTHER_SESSION), {
        'session': OTHER_SESSION,
        'is_secure_channel_lost': False,
    }),
    ('open_secure_channel_raises', lambda s: s.channel_open_failed(), {
        'session': None,
        'is_secure_channel_lost': True,
    }),
    ('card_refuses_the_open', lambda s: s.channel_open_refused(), {
        'session': None,
        'is_secure_channel_lost': False,
    }),
    ('card_resets_the_channel', lambda s: s.channel_reset(), {
        'session': None,
        'is_secure_channel_lost': False,
    }),
    ('right_pin', lambda s: s.pin_verified(), {
        'is_pin_verified': True,
        'pin_tries_left': None,
    }),
    ('wrong_pin', lambda s: s.pin_rejected(1), {
        'is_pin_verified': False,
        'pin_tries_left': 1,
    }),
    ('pin_unblocked', lambda s: s.pin_unblocked(), {
        'is_pin_verified': True,
        'pin_tries_left': None,
        'puk_tries_left': None,
    }),
    ('wrong_puk', lambda s: s.puk_rejected(1), {
        'is_pin_verified': False,
        'puk_tries_left': 1,
    }),
    ('pair', lambda s: s.paired(OTHER_PAIRING), {'pairing': OTHER_PAIRING}),
    ('unpair_own_slot', lambda s: s.unpaired(PAIRING.slot), {'pairing': None}),
    ('unpair_other_slot', lambda s: s.unpaired(OTHER_PAIRING.slot), {}),
    ('lee_seed_loaded', lambda s: s.key_loaded(is_lee_seed=True), {
        'is_lee_mode': True,
    }),
    ('other_key_loaded', lambda s: s.key_loaded(is_lee_seed=False), {
        'is_lee_mode': False,
    }),
    ('key_generated', lambda s: s.key_generated(), {'is_lee_mode': False}),
    ('key_removed', lambda s: s.key_removed(), {'is_lee_mode': False}),
    ('factory_reset', lambda s: s.factory_reset_done(), {
        'session': None,
        'is_secure_channel_lost': False,
        'is_pin_verified': False,
        'pin_tries_left': None,
        'puk_tries_left': None,
        'is_initialized': False,
        'pairing': None,
        'is_lee_mode': False,
    }),
    ('other_pin_failure', lambda s: s.pin_unverified(), {
        'is_pin_verified': False,
    }),
]


@pytest.mark.parametrize(
    'start', [verified_state, rejected_state, lost_state])
@pytest.mark.parametrize(
    'event,changes', [(e, c) for _, e, c in EVENTS],
    ids=[name for name, _, _ in EVENTS])
def test_event_sets_only_its_fields(start, event, changes):
    state = start()
    expected = {**fields(state), **changes}

    event(state)

    assert fields(state) == expected


@pytest.mark.parametrize('initialized', [True, False])
@pytest.mark.parametrize('version', [(3, 2), (4, 0)])
def test_select_takes_initialized_from_the_card(version, initialized):
    state = card_state(initialized=not initialized)

    state.selected(application_info(version, initialized))

    assert state.is_initialized is initialized


@pytest.mark.parametrize('instance', [None, 1, 2])
def test_first_select_keeps_the_pairing(instance):
    state = CardState()
    state.paired(PAIRING)

    state.selected(application_info(), instance)

    assert state.pairing == PAIRING


@pytest.mark.parametrize('before,after,kept', [
    (None, None, True),
    (2, 2, True),
    (None, 1, False),
    (1, None, False),
    (1, 2, False),
])
def test_select_of_another_instance_clears_the_pairing(before, after, kept):
    state = CardState()
    state.selected(application_info(), before)
    state.paired(PAIRING)

    state.selected(application_info(), after)

    assert state.pairing == (PAIRING if kept else None)


def test_assigning_no_pairing_clears_it():
    state = card_state(pairing=PAIRING)

    state.paired(None)

    assert state.pairing is None


def test_unpair_without_a_pairing():
    state = card_state()

    state.unpaired(0)

    assert state.pairing is None


def test_new_state_knows_nothing():
    state = CardState()

    assert state.application_info is None
    assert not state.is_selected
    assert state.version == (0, 0)
    assert state.identity_certificate is None
    assert state.card_public_key is None
    assert state.session is None
    assert not state.is_secure_channel_open
    assert not state.is_secure_channel_lost
    assert not state.is_initialized
    assert not state.is_pin_verified
    assert state.pin_tries_left is None
    assert state.puk_tries_left is None
    assert state.pairing is None
    assert not state.is_lee_mode


def test_v3_card_is_never_in_lee_mode():
    state = CardState()

    state.selected(application_info((3, 2), initialized=True))

    assert not state.is_lee_mode


def test_selected_state_reads_the_application_info():
    certificate = b'\x02' * 98
    state = CardState()

    state.selected(application_info((4, 1), identity_certificate=certificate))

    assert state.is_selected
    assert state.version == (4, 1)
    assert state.identity_certificate == certificate
    assert state.card_public_key is None


def test_v1_card_public_key_comes_from_select():
    state = CardState()

    state.selected(application_info((3, 2)))

    assert state.card_public_key == CARD_PUBLIC_KEY


def test_secure_channel_is_open_while_the_session_is():
    session = open_session()
    state = CardState()
    state.channel_opened(session)
    assert state.is_secure_channel_open

    session.close()

    assert state.session is session
    assert not state.is_secure_channel_open


def test_secure_channel_is_lost_when_its_session_closes():
    session = open_session()
    state = CardState()
    state.channel_opened(session)
    assert not state.is_secure_channel_lost

    session.close()

    assert state.is_secure_channel_lost


def test_opening_loses_nothing_when_no_channel_opened_before():
    state = CardState()
    state.selected(application_info())

    state.channel_opening()

    assert not state.is_secure_channel_lost


@pytest.mark.parametrize('name', [
    'application_info', 'session', 'pairing', 'is_initialized',
    'is_pin_verified', 'pin_tries_left', 'puk_tries_left', 'is_selected',
    'version', 'identity_certificate', 'card_public_key',
    'is_secure_channel_open', 'is_secure_channel_lost', 'is_lee_mode',
])
def test_fields_are_read_only(name):
    state = CardState()

    with pytest.raises(AttributeError):
        setattr(state, name, None)
