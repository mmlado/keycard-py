from enum import Enum, auto
from functools import wraps
from typing import Callable, TypeVar, ParamSpec, cast

from .exceptions import (
    NotInitializedError,
    NotSelectedError,
    PINNotVerifiedError,
    SecureChannelNotOpenError,
    UnsupportedByAppletError,
)
from .card_interface import CardInterface
from .card_state import CardState
from .secure_channel import SecureChannelVersion, channel_version

P = ParamSpec("P")
R = TypeVar("R")


NOT_SELECTED = 'Card Selection must be satisfied.'
NOT_INITIALIZED = 'Card Initialization must be satisfied.'


class Need(Enum):
    '''A state of the card a command needs before it is sent.'''
    SELECTED = auto()
    INITIALIZED = auto()
    SECURE_CHANNEL = auto()
    PIN_VERIFIED = auto()
    SECURE_CHANNEL_V1 = auto()


def check(
    state: CardState,
    need: Need,
    operation: str = 'This command'
) -> None:
    '''
    Checks that the card's state meets a need.

    Args:
        state (CardState): The card's state.
        need (Need): What the command needs.
        operation (str): What needs it, named in the Secure Channel V1
            message.

    Raises:
        InvalidStateError: If the state does not meet the need; the
            subclass says which.
    '''
    if need is Need.SELECTED:
        if not state.is_selected:
            raise NotSelectedError(NOT_SELECTED)
    elif need is Need.INITIALIZED:
        if not state.is_initialized:
            raise NotInitializedError(NOT_INITIALIZED)
    elif need is Need.SECURE_CHANNEL:
        if not state.is_secure_channel_open:
            raise SecureChannelNotOpenError(
                'Secure Channel must be satisfied.')
        # Applet 4.x answers most commands before INIT with an empty success.
        check(state, Need.INITIALIZED)
    elif need is Need.PIN_VERIFIED:
        if not state.is_pin_verified:
            raise PINNotVerifiedError('PIN verification must be satisfied.')
        check(state, Need.INITIALIZED)
    elif need is Need.SECURE_CHANNEL_V1:
        if channel_version(state.version) != SecureChannelVersion.V1:
            raise UnsupportedByAppletError(
                f'{operation} requires Secure Channel V1')


def requires(*needs: Need) -> Callable[[Callable[P, R]], Callable[P, R]]:
    '''
    Checks the needs against the state of the command's card, its first
    argument, before the command runs: Secure Channel V1 first, then the
    others in the order given.

    Raises:
        TypeError: If the first argument is not a CardInterface.
        InvalidStateError: If the card's state does not meet a need.
    '''
    ordered = sorted(needs, key=lambda n: n is not Need.SECURE_CHANNEL_V1)

    def decorator(func: Callable[P, R]) -> Callable[P, R]:
        @wraps(func)
        def wrapper(*args: P.args, **kwargs: P.kwargs) -> R:
            card = args[0]
            if not isinstance(card, CardInterface):
                raise TypeError("First argument must be a CardInterface")
            for need in ordered:
                check(card.state, need, func.__name__)
            return func(*args, **kwargs)
        return cast(Callable[P, R], wrapper)
    return decorator
