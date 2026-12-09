import pytest
from unittest.mock import Mock
from keycard.card_interface import CardInterface

from tests.states import card_state


@pytest.fixture
def card():
    mock = Mock(spec=CardInterface)
    mock.state = card_state()
    return mock
