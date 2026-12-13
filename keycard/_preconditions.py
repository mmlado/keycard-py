from enum import Enum, auto
from functools import wraps
from typing import TYPE_CHECKING, Callable, TypeVar, ParamSpec, cast

from .exceptions import (
    InvalidStateError,
    NotInitializedError,
    NotSelectedError,
    PINNotVerifiedError,
    SecureChannelNotOpenError,
    UnsupportedByAppletError,
)
from .card_state import CardState
from .secure_channel import SecureChannelVersion, channel_version

if TYPE_CHECKING:
    from .keycard import KeyCard

P = ParamSpec("P")
R = TypeVar("R")


NOT_SELECTED = 'Card Selection must be satisfied.'
NOT_INITIALIZED = 'Card Initialization must be satisfied.'
SECURE_CHANNEL_LOST = (
    'Secure channel lost: select the applet or open the secure channel '
    'again first')


class Need(Enum):
    '''A state of the card a command needs before it is sent.'''
    SELECTED = auto()
    INITIALIZED = auto()
    SECURE_CHANNEL = auto()
    PIN_VERIFIED = auto()
    SECURE_CHANNEL_V1 = auto()
    APPLET_4 = auto()
    SECURE_CHANNEL_NOT_LOST = auto()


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
        operation (str): What needs it, named in the Secure Channel V1 and
            applet 4.0 messages.

    Raises:
        InvalidStateError: If the state does not meet the need; a
            subclass says which, except for SECURE_CHANNEL_NOT_LOST.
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
    elif need is Need.APPLET_4:
        if channel_version(state.version) != SecureChannelVersion.V2:
            raise UnsupportedByAppletError(
                f'{operation} needs applet 4.0 or later')
    elif need is Need.SECURE_CHANNEL_NOT_LOST:
        if state.is_secure_channel_lost:
            raise InvalidStateError(SECURE_CHANNEL_LOST)


def requires(*needs: Need) -> Callable[[Callable[P, R]], Callable[P, R]]:
    '''
    Checks the needs against the state of the command's card, its first
    argument, before the command runs: Secure Channel V1 first, then the
    others in the order given.

    Raises:
        InvalidStateError: If the card's state does not meet a need.
    '''
    ordered = sorted(needs, key=lambda n: n is not Need.SECURE_CHANNEL_V1)

    def decorator(func: Callable[P, R]) -> Callable[P, R]:
        @wraps(func)
        def wrapper(*args: P.args, **kwargs: P.kwargs) -> R:
            state = cast('KeyCard', args[0]).state
            for need in ordered:
                check(state, need, func.__name__)
            return func(*args, **kwargs)
        return cast(Callable[P, R], wrapper)
    return decorator
