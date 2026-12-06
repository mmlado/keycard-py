class KeyCardError(Exception):
    """Base exception for Keycard SDK"""

    pass


class APDUError(KeyCardError):
    """Raised when APDU returns non-success status word."""

    def __init__(self, sw: int, message: str | None = None):
        self.sw = sw
        super().__init__(message or f"APDU failed with SW={sw:04X}")


class InvalidResponseError(KeyCardError):
    """Raised when response parsing fails."""

    pass


class TransportError(KeyCardError):
    """Raised there are no readers"""
    pass


class CardInUseError(TransportError):
    """Raised when another program's connection keeps the card from us."""
    pass


class InvalidStateError(KeyCardError):
    """Raised when a precondition is not met."""
    def __init__(self, message: str):
        super().__init__(message)


class NotSelectedError(InvalidStateError):
    """Raised when the card is not selected."""


class NotInitializedError(InvalidStateError):
    """Raised when the card is not initialized."""


class SecureChannelNotOpenError(InvalidStateError):
    """Raised when a command needs an open secure channel."""


class PINNotVerifiedError(InvalidStateError):
    """Raised when a command needs a verified PIN."""


class UnsupportedByAppletError(InvalidStateError):
    """Raised for a command or option the card's applet does not have."""


class UntrustedCardError(KeyCardError):
    """Raised when a card's identity cannot be verified as trusted."""
    pass


class WrongPINError(APDUError):
    """Raised for a wrong PIN; tries_left says how many tries remain."""
    def __init__(self, sw: int, message: str | None = None):
        super().__init__(sw, message or f'Wrong PIN, tries left: {sw & 0x0F}')

    @property
    def tries_left(self) -> int:
        return self.sw & 0x0F


class WrongPUKError(APDUError):
    """Raised for a wrong PUK; tries_left says how many tries remain."""
    def __init__(self, sw: int, message: str | None = None):
        super().__init__(sw, message or f'Wrong PUK, tries left: {sw & 0x0F}')

    @property
    def tries_left(self) -> int:
        return self.sw & 0x0F


class PINBlockedError(WrongPINError):
    """Raised when the PIN has no tries left; unblock_pin() frees it."""
    def __init__(self, sw: int = 0x63C0):
        super().__init__(sw, 'PIN is blocked')


class PUKBlockedError(WrongPUKError):
    """Raised when the PUK has no tries left; factory_reset() remains."""
    def __init__(self, sw: int = 0x63C0):
        super().__init__(sw, 'PUK is blocked')
