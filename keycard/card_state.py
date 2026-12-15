from typing import Optional

from .pairing import Pairing
from .parsing.application_info import ApplicationInfo
from .secure_channel import SecureChannel


class CardState:
    '''
    What is known of a card: its answer to SELECT, the session, whether the
    card may hold a secure channel, the Pairing, the state of the PIN, and
    LEE Mode. Events change it; everything else reads it.
    '''

    def __init__(self) -> None:
        self._application_info: Optional[ApplicationInfo] = None
        self._instance: Optional[int] = None
        self._session: Optional[SecureChannel] = None
        self._card_may_hold_channel = False
        self._pairing: Optional[Pairing] = None
        self._is_initialized = False
        self._is_pin_verified = False
        self._pin_tries_left: Optional[int] = None
        self._puk_tries_left: Optional[int] = None
        self._is_lee_mode = False

    @property
    def application_info(self) -> Optional[ApplicationInfo]:
        '''The card's answer to the last SELECT, or None before one.'''
        return self._application_info

    @property
    def session(self) -> Optional[SecureChannel]:
        '''The secure channel session, which may have closed since.'''
        return self._session

    @property
    def pairing(self) -> Optional[Pairing]:
        '''The Pairing a Secure Channel V1 card opens its channel with.'''
        return self._pairing

    @property
    def is_initialized(self) -> bool:
        '''Whether the card has its PIN, PUK and pairing secret.'''
        return self._is_initialized

    @property
    def is_pin_verified(self) -> bool:
        '''Whether the card holds the PIN as verified.'''
        return self._is_pin_verified

    @property
    def pin_tries_left(self) -> Optional[int]:
        '''PIN tries the card allows after a wrong PIN, else None.'''
        return self._pin_tries_left

    @property
    def puk_tries_left(self) -> Optional[int]:
        '''PUK tries the card allows after a wrong PUK, else None.'''
        return self._puk_tries_left

    @property
    def is_lee_mode(self) -> bool:
        '''Whether the card holds a LEE seed (applet 4.0 and later).'''
        return self._is_lee_mode

    @property
    def is_selected(self) -> bool:
        '''Whether the Keycard applet has been selected.'''
        return self._application_info is not None

    @property
    def version(self) -> tuple[int, int]:
        '''The applet's major and minor version, (0, 0) before SELECT.'''
        if self._application_info is None:
            return (0, 0)
        return (
            self._application_info.version_major,
            self._application_info.version_minor,
        )

    @property
    def identity_certificate(self) -> Optional[bytes]:
        '''The card's Identity Certificate from SELECT (4.x only).'''
        if self._application_info is None:
            return None
        return self._application_info.identity_certificate

    @property
    def card_public_key(self) -> Optional[bytes]:
        '''The card's Secure Channel V1 public key from SELECT (3.x only).'''
        if self._application_info is None:
            return None
        return self._application_info.ecc_public_key

    @property
    def is_secure_channel_open(self) -> bool:
        '''Whether there is a session and it is open.'''
        return self._session is not None and self._session.is_open

    @property
    def is_secure_channel_lost(self) -> bool:
        '''
        Whether the card may hold a secure channel that has no open session
        here, as after a transport error: a channel opened, or an open
        failed after sending, since the last SELECT, FACTORY RESET, open
        the card refused or plain 6982 answer to a secured command, and no
        session is open now.
        '''
        return self._card_may_hold_channel and not self.is_secure_channel_open

    def selecting(self) -> None:
        '''SELECT is to be sent, which ends the session.'''
        self._session = None

    def selected(
        self,
        info: ApplicationInfo,
        instance: Optional[int] = None
    ) -> None:
        '''The card answered SELECT, of this instance, with this.'''
        if self.is_selected and instance != self._instance:
            self._pairing = None
        self._application_info = info
        self._instance = instance
        self._session = None
        self._card_may_hold_channel = False
        self._is_pin_verified = False
        self._pin_tries_left = None
        self._puk_tries_left = None
        self._is_initialized = info.is_initialized
        self._is_lee_mode = info.is_lee_mode

    def initialized(self) -> None:
        '''The card accepted INIT.'''
        self._is_initialized = True

    def channel_opening(self) -> None:
        '''A secure channel is to open, which ends the session.'''
        self._session = None

    def channel_opened(self, session: SecureChannel) -> None:
        '''A secure channel opened with this session.'''
        self._session = session
        self._card_may_hold_channel = True

    def channel_open_failed(self) -> None:
        '''Opening a secure channel failed after sending to the card.'''
        self._session = None
        self._card_may_hold_channel = True

    def channel_open_refused(self) -> None:
        '''The card answered opening a secure channel with an error.'''
        self._session = None
        self._card_may_hold_channel = False

    def channel_reset(self) -> None:
        '''The card reset its secure channel and answered a command plain.'''
        self._session = None
        self._card_may_hold_channel = False

    def pin_verified(self) -> None:
        '''The card accepted the PIN.'''
        self._is_pin_verified = True
        self._pin_tries_left = None

    def pin_rejected(self, tries_left: int) -> None:
        '''The card refused a wrong PIN and allows this many more tries.'''
        self._is_pin_verified = False
        self._pin_tries_left = tries_left

    def pin_unblocked(self) -> None:
        '''The card accepted the PUK and the new PIN.'''
        self._is_pin_verified = True
        self._pin_tries_left = None
        self._puk_tries_left = None

    def puk_rejected(self, tries_left: int) -> None:
        '''The card refused a wrong PUK and allows this many more tries.'''
        self._is_pin_verified = False
        self._puk_tries_left = tries_left

    def pin_unverified(self) -> None:
        '''VERIFY PIN or UNBLOCK PIN failed otherwise.'''
        self._is_pin_verified = False

    def paired(self, pairing: Optional[Pairing]) -> None:
        '''This Pairing was made or assigned.'''
        self._pairing = pairing

    def unpaired(self, slot: int) -> None:
        '''The card freed this pairing slot.'''
        if self._pairing is not None and self._pairing.slot == slot:
            self._pairing = None

    def key_loaded(self, is_lee_seed: bool) -> None:
        '''The card accepted LOAD KEY, with a LEE seed or another key.'''
        self._is_lee_mode = is_lee_seed

    def key_generated(self) -> None:
        '''The card accepted GENERATE KEY.'''
        self._is_lee_mode = False

    def key_removed(self) -> None:
        '''The card accepted REMOVE KEY.'''
        self._is_lee_mode = False

    def factory_reset_done(self) -> None:
        '''The card accepted FACTORY RESET.'''
        self._session = None
        self._card_may_hold_channel = False
        self._is_pin_verified = False
        self._pin_tries_left = None
        self._puk_tries_left = None
        self._is_initialized = False
        self._pairing = None
        self._is_lee_mode = False
