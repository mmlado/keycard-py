import pytest
from unittest.mock import Mock
from keycard.keycard import KeyCard

from tests.states import card_state


@pytest.fixture
def card():
    mock = Mock(spec=KeyCard)
    mock.state = card_state()
    return mock
