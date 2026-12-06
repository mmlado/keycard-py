import pytest
from keycard.card_interface import CardInterface
from keycard.card_state import CardState
from keycard.preconditions import make_precondition
from keycard.exceptions import InvalidStateError

from tests.states import card_state


class DummyCard(CardInterface):
    def __init__(self, state):
        self._state = state

    @property
    def state(self):
        return self._state


def test_precondition_passes_when_attribute_true():
    @make_precondition('is_selected')
    def do_something(card):
        return "success"
    card = DummyCard(card_state())
    assert do_something(card) == "success"


def test_precondition_raises_when_attribute_false():
    @make_precondition('is_selected')
    def do_something(card):
        return "should not reach"
    card = DummyCard(CardState())
    with pytest.raises(InvalidStateError) as exc:
        do_something(card)
    assert "Is Selected must be satisfied." in str(exc.value)


def test_precondition_raises_when_attribute_missing():
    @make_precondition('is_ready')
    def do_something(card):
        return "should not reach"
    card = DummyCard(card_state())
    with pytest.raises(InvalidStateError) as exc:
        do_something(card)
    assert "Is Ready must be satisfied." in str(exc.value)


def test_precondition_custom_display_name():
    @make_precondition('is_selected', display_name="Custom Name")
    def do_something(card):
        return "success"
    card = DummyCard(CardState())
    with pytest.raises(InvalidStateError) as exc:
        do_something(card)
    assert "Custom Name must be satisfied." in str(exc.value)


def test_precondition_passes_args_kwargs():
    @make_precondition('is_selected')
    def do_something(card, x, y=2):
        return x + y
    card = DummyCard(card_state())
    assert do_something(card, 3, y=4) == 7


def test_precondition_on_initialized_card():
    @make_precondition('is_secure_channel_open', on_initialized_card=True)
    def do_something(card):
        return "should not reach"
    card = DummyCard(card_state(initialized=False))
    with pytest.raises(InvalidStateError, match='Card Initialization'):
        do_something(card)
