import os
from types import TracebackType
from typing import Iterable, Optional

from . import constants
from ._commands import (
    credentials,
    export_key,
    init,
    load_key,
    pair,
    sign,
    storage,
)
from .apdu import APDUResponse, command, response_data
from .constants import DerivationOption, PairingMode, SigningAlgorithm
from .card_state import CardState
from .crypto.ecdh import uncompressed_public_key
from ._preconditions import Need, check, requires
from .exceptions import (
    APDUError,
    InvalidResponseError,
    InvalidStateError,
    NotSelectedError,
    PINBlockedError,
    PUKBlockedError,
    SecureChannelNotOpenError,
    UnsupportedByAppletError,
    WrongPINError,
    WrongPUKError,
)
from .parsing.application_info import ApplicationInfo
from .parsing.application_status import ApplicationStatus
from .parsing.exported_key import ExportedKey
from .parsing.identity import parse as parse_identity
from .parsing.keypath import KeyPath, parse as parse_key_path
from .parsing.lee_keys import LeeKeys
from .parsing.signature_result import SignatureResult
from .pairing import Pairing
from .transport import CardTransport, Transport
from .secure_channel import (
    SecureChannel,
    SecureChannelV1,
    SecureChannelV2,
    SecureChannelVersion,
    channel_version,
)

SW_PIN_NOT_BLOCKED = 0x6985


class _WatchedTransport:
    '''Passes APDUs on to a transport and notes whether it sent any.'''

    def __init__(self, transport: CardTransport) -> None:
        self._transport = transport
        self.sent = False

    def connect(self) -> None:
        self._transport.connect()

    def disconnect(self) -> None:
        self._transport.disconnect()

    def send_apdu(self, apdu: bytes) -> APDUResponse:
        self.sent = True
        return self._transport.send_apdu(apdu)


class KeyCard:
    '''
    High-level interface for interacting with a Keycard device.

    This class provides convenient methods to manage pairing, secure channels,
    and card operations.
    '''

    def __init__(
        self,
        transport: Optional[CardTransport] = None,
        ca_public_keys: Optional[Iterable[bytes]] = None,
        trusted_identity_keys: Optional[Iterable[bytes]] = None
    ):
        '''
        Initializes the KeyCard interface.

        Args:
            transport (CardTransport): Used for APDU communication. Defaults
                to a PC/SC Transport on the first reader.
            ca_public_keys: Keycard CA public keys trusted to sign Identity
                Certificates. Defaults to the official Keycard CA.
            trusted_identity_keys: Card Identity Keys trusted even without a
                certificate from a trusted CA.
        '''
        self.transport: CardTransport = (
            Transport() if transport is None else transport)
        self.ca_public_keys: list[bytes] = (
            list(ca_public_keys)
            if ca_public_keys is not None
            else [constants.OFFICIAL_CA_PUBLIC_KEY]
        )
        self.trusted_identity_keys: list[bytes] = list(
            trusted_identity_keys or [])
        self._state = CardState()

    def __enter__(self) -> 'KeyCard':
        self.transport.connect()
        return self

    def __exit__(
        self,
        type_: type[BaseException] | None,
        value: BaseException | None,
        traceback: TracebackType | None
    ) -> None:
        self.transport.disconnect()

    @property
    def state(self) -> CardState:
        '''
        What is known of the card, from SELECT and the later commands.

        Returns:
            CardState: The card's state.
        '''
        return self._state

    @property
    def is_selected(self) -> bool:
        '''
        Checks if the Keycard applet has been selected.

        Returns:
            bool: True if a card is selected, False otherwise.
        '''
        return self._state.is_selected

    @property
    def is_secure_channel_open(self) -> bool:
        '''
        Checks if a secure channel is currently open.

        Returns:
            bool: True if a secure channel is established, False otherwise.
        '''
        return self._state.is_secure_channel_open

    @property
    def is_initialized(self) -> bool:
        '''
        Checks if the Keycard is initialized.

        Returns:
            bool: True if the Keycard is initialized, False otherwise.
        '''
        return self._state.is_initialized

    @property
    def is_pin_verified(self) -> bool:
        '''
        Checks if the user PIN has been verified.

        Returns:
            bool: True if the PIN is verified, False otherwise.
        '''
        return self._state.is_pin_verified

    @property
    def version(self) -> tuple[int, int]:
        '''
        Retuns tuple with major and minor version number

        Returns:
            [int, int]: [major_version, minor_version], (0, 0) before
                select().
        '''
        return self._state.version

    @property
    def secure_channel_version(self) -> Optional[SecureChannelVersion]:
        '''
        The secure channel version the selected card uses.

        Returns:
            SecureChannelVersion: V2 from applet 4.0, V1 before, or None
                before select().
        '''
        if not self._state.is_selected:
            return None
        return channel_version(self._state.version)

    @property
    def identity_certificate(self) -> Optional[bytes]:
        '''
        The card's Identity Certificate from SELECT (4.x only).

        Returns:
            bytes: The 98-byte certificate, or None.
        '''
        return self._state.identity_certificate

    @property
    def card_public_key(self) -> Optional[bytes]:
        '''
        The card's Secure Channel V1 public key from SELECT (3.x only).

        Returns:
            bytes: The public key, or None.
        '''
        return self._state.card_public_key

    @property
    def session(self) -> Optional[SecureChannel]:
        '''
        The session of the last secure channel opened, which may have closed
        since; ``is_secure_channel_open`` tells whether it is open. None
        before one opens, while one is opening, after an open that failed,
        after SELECT or FACTORY RESET, and after the card closed its channel
        with a plain 6982.

        Returns:
            SecureChannel: The session, or None.
        '''
        return self._state.session

    @property
    def pin_tries_left(self) -> Optional[int]:
        '''
        PIN tries the card allows after a wrong PIN; None until one, and
        after a right PIN, unblock_pin(), select() or factory_reset().

        Returns:
            int: The PIN tries left, or None.
        '''
        return self._state.pin_tries_left

    @property
    def puk_tries_left(self) -> Optional[int]:
        '''
        PUK tries the card allows after a wrong PUK; None until one, and
        after unblock_pin(), select() or factory_reset().

        Returns:
            int: The PUK tries left, or None.
        '''
        return self._state.puk_tries_left

    @property
    def pairing(self) -> Optional[Pairing]:
        '''
        The Pairing that open_secure_channel() uses on a Secure Channel V1
        card. pair() sets it; assign a stored one for a later session.

        Returns:
            Pairing: The Pairing, or None.
        '''
        return self._state.pairing

    @pairing.setter
    def pairing(self, pairing: Optional[Pairing]) -> None:
        self._state.paired(pairing)

    @property
    def is_lee_mode(self) -> bool:
        '''
        Whether the card holds a LEE seed, which export_lee() needs. SELECT
        reports it; load_key(), generate_key(), remove_key() and
        factory_reset() change it.

        Returns:
            bool: True if the card is in LEE mode, False otherwise.
        '''
        return self._state.is_lee_mode

    def select(self, instance: Optional[int] = None) -> 'ApplicationInfo':
        '''
        Selects the Keycard applet and retrieves application metadata.

        Selecting the applet closes any secure channel on the card, so the
        session and PIN state are reset. The session ends also when this
        raises after sending; the card may still hold its channel then, and
        ``state.is_secure_channel_lost`` says so.

        Each instance of the applet has its own PIN, keys and pairings, so
        selecting another ``instance`` than the last ``select()`` did sets
        ``pairing`` to None. Not giving one counts as another than giving
        any. The first ``select()`` keeps a ``pairing`` assigned before.

        Args:
            instance (int): The index of the applet's instance, 1 to 255:
                the last byte of its AID. By default the card chooses the
                instance.

        Returns:
            ApplicationInfo: The card's application information.

        Raises:
            ValueError: If the instance is not 1 to 255.
            APDUError: If the card returns a failure status word, as when it
                has no such instance.
            InvalidResponseError: If the reply is malformed, or its Secure
                Channel V1 public key is not a valid point. A card that has
                no such instance can also cause this while a secure channel
                is open, by answering inside it.
        '''
        aid = constants.KEYCARD_AID
        if instance is not None:
            if not 1 <= instance <= 255:
                raise ValueError('Instance must be between 1 and 255')
            aid += bytes([instance])

        self._state.selecting()
        info = ApplicationInfo.parse(self.send_apdu(
            cla=constants.CLAISO7816,
            ins=constants.INS_SELECT,
            p1=0x04,
            p2=0x00,
            data=aid
        ))
        self._state.selected(info, instance)
        return info

    @requires(Need.SELECTED)
    def init(
        self,
        pin: str,
        puk: str,
        pairing_secret: Optional[str | bytes] = None,
        pin_retries: Optional[int] = None,
        puk_retries: Optional[int] = None,
        alt_pin: Optional[str] = None
    ) -> None:
        '''
        Initializes the card with its credentials.

        Secure Channel V1 cards need the pairing secret. Secure Channel V2
        cards take none; the channel is opened if needed and stays open.

        Args:
            pin (str): The 6-digit PIN.
            puk (str): The 12-digit PUK.
            pairing_secret (str | bytes): The pairing secret, Secure Channel
                V1 only: 32 bytes, or a passphrase converted to them.
            pin_retries (int): PIN attempts, 2 to 10 on Secure Channel V1
                and 2 to 6 on V2 (default 3).
            puk_retries (int): PUK attempts, 3 to 12 (default 5).
            alt_pin (str): Optional 6-digit Alternate PIN.

        Raises:
            NotSelectedError: If the card is not selected, or a Secure
                Channel V1 card reported no public key.
            TypeError: If the PIN, the PUK or the Alternate PIN is not a
                string.
            ValueError: If the pairing secret is missing on V1, given on V2,
                or bytes but not 32 of them, the PIN or Alternate PIN is not
                6 ASCII digits, the PUK not 12, or a parameter is out of
                range.
            UntrustedCardError: If a V2 card is not trusted.
            InvalidResponseError: If a V2 card reported no Identity
                Certificate, or opening its channel or the INIT reply does
                not verify.
            APDUError: If the card returns a failure status word.
        '''
        version = channel_version(self._state.version)
        data = init.init_data(
            version,
            pin,
            puk,
            pairing_secret,
            pin_retries=pin_retries,
            puk_retries=puk_retries,
            alt_pin=alt_pin,
            card_public_key=self._state.card_public_key,
        )
        if version == SecureChannelVersion.V2:
            if not self._state.is_secure_channel_open:
                self.open_secure_channel()
            self.send_secure_apdu(ins=constants.INS_INIT, data=data)
        else:
            self.send_apdu(ins=constants.INS_INIT, data=data)
        self._state.initialized()

    @requires(Need.SELECTED)
    def ident(self, challenge: Optional[bytes] = None) -> bytes:
        '''
        Sends an identity challenge to the card, through the secure channel
        when one is open. Applet 4.0 and later have no such command: there
        the identity is in ``identity_certificate`` after ``select()``.

        Args:
            challenge (bytes): A challenge (nonce or data) to send to the
                card. If None, a random 32-byte challenge is generated.

        Returns:
            bytes: The public key extracted from the card's identity response.

        Raises:
            InvalidStateError: If the card is not selected, the applet is
                4.0 or later, or the secure channel is lost (see
                ``open_secure_channel``).
            APDUError: If the card returns a failure status word.
            InvalidResponseError: If the reply is malformed or the signature
                does not verify.
        '''
        if channel_version(self._state.version) == SecureChannelVersion.V2:
            raise UnsupportedByAppletError(
                'Applet 4.0 and later have no IDENTIFY CARD: the identity is '
                'in KeyCard.identity_certificate after select(), and is '
                'checked when the secure channel opens')

        challenge = challenge or os.urandom(32)

        # With a channel open the applet reads IDENTIFY CARD as secured.
        response = self._send_secure_or_plain(
            ins=constants.INS_IDENT, data=challenge)

        return parse_identity(challenge, response)

    def open_secure_channel(self) -> None:
        '''
        Opens a secure session with the card.

        Secure Channel V1 cards use ``pairing`` (set by ``pair()`` or
        assigned) and run MUTUALLY AUTHENTICATE. Secure Channel V2 cards need
        an Identity Certificate signed by one of ``ca_public_keys``, or an
        Identity Key in ``trusted_identity_keys``.

        A session that was open ends, also when this raises. The card may
        still hold a channel then: the one that was open, or the new one
        when the open fails after sending, unless the card refused it with
        an error status word. ``state.is_secure_channel_lost`` is then true
        until ``select()``, ``factory_reset()``, or an open that succeeds or
        that the card refuses.

        Raises:
            NotSelectedError: If the card is not selected, or a V1 card
                reported no public key.
            NotInitializedError: If a V1 card is not initialized.
            InvalidStateError: If a V1 card has no pairing.
            UntrustedCardError: If a V2 card is not trusted.
            InvalidResponseError: If a V2 card reported no Identity
                Certificate, or the handshake does not verify.
            APDUError: If the card returns a failure status word.
        '''
        self._state.channel_opening()
        transport = _WatchedTransport(self.transport)
        try:
            session = self._open_session(transport)
        except APDUError:
            # The card answers in plain only with its channel closed.
            self._state.channel_open_refused()
            raise
        except BaseException:
            # Unsent, the open leaves the card's channel as it was.
            if transport.sent:
                self._state.channel_open_failed()
            raise
        self._state.channel_opened(session)

    def _open_session(self, transport: CardTransport) -> SecureChannel:
        check(self._state, Need.SELECTED)
        if channel_version(self._state.version) == SecureChannelVersion.V2:
            certificate = self._state.identity_certificate
            if certificate is None:
                raise InvalidResponseError(
                    'Card did not report an Identity Certificate')
            return SecureChannelV2.open(
                transport, certificate, self.ca_public_keys,
                self.trusted_identity_keys)

        check(self._state, Need.INITIALIZED)
        pairing = self._state.pairing
        if pairing is None:
            raise InvalidStateError(
                'Secure Channel V1 needs a pairing: call pair() or set '
                'pairing')
        card_public_key = self._state.card_public_key
        if not card_public_key:
            raise NotSelectedError('Card not selected or missing public key')
        return SecureChannelV1.open(transport, pairing, card_public_key)

    @requires(Need.SECURE_CHANNEL_V1, Need.INITIALIZED)
    def pair(
        self,
        pairing_secret: str | bytes,
        pairing_mode: PairingMode = PairingMode.ANY
    ) -> Pairing:
        '''
        Pairs with the card using the pairing secret.

        Args:
            pairing_secret (str | bytes): The pairing secret: 32 bytes, or a
                passphrase converted to them.
            pairing_mode (PairingMode): The slot to pair into: PERSISTENT
                needs a free persistent slot, EPHEMERAL takes the ephemeral
                slot, and ANY takes a free persistent slot or else the
                ephemeral one.

        The pairing is stored in ``pairing`` for ``open_secure_channel``.

        Returns:
            Pairing: The pairing slot and key.

        Raises:
            InvalidStateError: If the card does not use Secure Channel V1, is
                not initialized, or may hold a secure channel, open or lost;
                select the applet again first.
            ValueError: If the pairing secret is bytes but not 32 of them.
            APDUError: If the card returns a non-success status word.
            InvalidResponseError: If response lengths or values are
                unexpected.
        '''
        secret = credentials.pairing_secret(pairing_secret)

        # The card refuses PAIR while it holds a channel.
        if (
            self._state.is_secure_channel_open
            or self._state.is_secure_channel_lost
        ):
            raise InvalidStateError(
                'Pairing needs the secure channel closed: select the applet '
                'again first')

        client_challenge = os.urandom(32)
        reply = self.send_apdu(
            ins=constants.INS_PAIR,
            p2=pairing_mode,
            data=client_challenge
        )
        cryptogram = pair.answer(secret, client_challenge, reply)
        reply = self.send_apdu(
            ins=constants.INS_PAIR,
            p1=0x01,
            data=cryptogram
        )
        pairing = Pairing(*pair.pairing(secret, reply))
        self._state.paired(pairing)
        return pairing

    def verify_pin(self, pin: str) -> bool:
        '''
        Verifies the user PIN with the card.

        Args:
            pin (str): The user-entered PIN.

        A failure after the command is sent also clears a previous
        verification, as a wrong PIN does on the card, except a plain 6982:
        the card closed its channel without looking at the PIN, so a
        previous verification stays. A call refused before anything is sent
        leaves it too. After a wrong PIN the number of tries left is in
        ``pin_tries_left``, which is None until then and after a right PIN.

        Returns:
            bool: True if PIN is valid, False if it is wrong and the card
                allows more tries.

        Raises:
            InvalidStateError: If no secure channel is open or the card is
                not initialized.
            TypeError: If the PIN is not a string.
            ValueError: If the PIN is not 6 ASCII digits.
            PINBlockedError: If the PIN has no tries left.
            APDUError: For other status word errors returned by the card.
        '''
        check(self._state, Need.SECURE_CHANNEL)
        data = credentials.pin(pin)

        try:
            self._send_secret(
                constants.INS_VERIFY_PIN, data, WrongPINError, PINBlockedError)
        except PINBlockedError:
            self._state.pin_rejected(0)
            raise
        except WrongPINError as error:
            self._state.pin_rejected(error.tries_left)
            return False
        except APDUError as error:
            if not self._card_closed_its_channel(error):
                self._state.pin_unverified()
            raise
        except BaseException:
            self._state.pin_unverified()
            raise
        self._state.pin_verified()
        return True

    @property
    def status(self) -> ApplicationStatus:
        '''
        Retrieves the application status using the secure session.

        Returns:
            ApplicationStatus: The PIN and PUK tries left, and whether a key
                is loaded; whether the card is initialized is
                ``is_initialized``.

        Raises:
            InvalidStateError: If the secure session is not open or the card
                is not initialized.
            APDUError: If the card returns a failure status word.
            InvalidResponseError: If the reply is malformed.
        '''
        check(self._state, Need.SECURE_CHANNEL)
        return ApplicationStatus.parse(
            self.send_secure_apdu(ins=constants.INS_GET_STATUS, p1=0x00))

    @property
    def get_key_path(self) -> str:
        '''
        Returns the key path of the current key, such as
        ``"m/44'/60'/0'/0/0"``, or ``"m"`` for the master key and when no
        key is loaded. Applet 4.0 and later keep no current key, so this
        raises InvalidStateError there.

        Returns:
            str: The key path from m, in the form the path arguments take.

        Raises:
            InvalidStateError: If the card does not use Secure Channel V1,
                the secure session is not open, or the card is not
                initialized.
            APDUError: If the card returns a failure status word.
            InvalidResponseError: If the reply is not a whole number of
                4-byte components.
        '''
        check(self._state, Need.SECURE_CHANNEL_V1, 'The current key path')
        check(self._state, Need.SECURE_CHANNEL)
        return parse_key_path(self.send_secure_apdu(
            ins=constants.INS_GET_STATUS, p1=0x01))

    @requires(Need.SECURE_CHANNEL_V1, Need.SECURE_CHANNEL, Need.PIN_VERIFIED)
    def unpair(self, index: int) -> None:
        '''
        Removes a pairing slot from the card.

        Args:
            index (int): Index of the pairing slot to remove.

        Raises:
            InvalidStateError: If the card does not use Secure Channel V1, no
                secure channel is open, the PIN is not verified, or the card
                is not initialized.
            APDUError: If the card returns a failure status word.
        '''
        self.send_secure_apdu(ins=constants.INS_UNPAIR, p1=index)
        self._state.unpaired(index)

    @requires(Need.SECURE_CHANNEL_V1, Need.SECURE_CHANNEL, Need.PIN_VERIFIED)
    def unpair_others(self) -> None:
        '''
        Removes the pairings of all other clients: it frees every persistent
        pairing slot but the one of ``pairing``. When ``pairing`` is None or
        in the ephemeral slot, it frees them all.

        When this raises after sending, some slots may be freed already.

        Raises:
            InvalidStateError: If the card does not use Secure Channel V1, no
                secure channel is open, the PIN is not verified, or the card
                is not initialized.
            APDUError: If the card returns a failure status word, other than
                the 6A86 for the slot after its last one.
            InvalidResponseError: If a reply does not verify.
        '''
        own_slot = self.pairing.slot if self.pairing is not None else None
        for slot in range(constants.EPHEMERAL_PAIRING_SLOT):
            if slot == own_slot:
                continue
            try:
                self.unpair(slot)
            except APDUError as error:
                # Applets of the same version differ in their number of slots.
                if error.sw == constants.SW_INCORRECT_P1P2:
                    return
                raise

    @requires(Need.SELECTED)
    def factory_reset(self) -> None:
        '''
        Sends the FACTORY_RESET command to the card.

        The card closes any secure channel, forgets its credentials and drops
        every pairing, so the session, PIN, initialization state, pairing
        and LEE Mode are reset.

        Raises:
            InvalidStateError: If the card is not selected.
            APDUError: If the card returns a failure status word.
        '''
        self.send_apdu(ins=constants.INS_FACTORY_RESET, p1=0xAA, p2=0x55)
        self._state.factory_reset_done()

    @requires(Need.SECURE_CHANNEL, Need.PIN_VERIFIED)
    def generate_key(self) -> bytes:
        '''
        Generates a new key on the card and returns the key UID.

        Returns:
            bytes: Key UID (SHA-256 of the public key)

        Raises:
            InvalidStateError: If no secure channel is open, the PIN is not
                verified, or the card is not initialized.
            APDUError: If the response status word is not 0x9000
        '''
        key_uid = self.send_secure_apdu(ins=constants.INS_GENERATE_KEY)
        self._state.key_generated()
        return key_uid

    def change_pin(self, new_value: str) -> None:
        '''
        Changes the user PIN on the card.

        Args:
            new_value (str): The new PIN value to set.

        Raises:
            InvalidStateError: If no secure channel is open, the PIN is not
                verified, or the card is not initialized.
            TypeError: If the new PIN is not a string.
            ValueError: If the new PIN is not 6 ASCII digits.
            APDUError: If the response status word is not 0x9000.
        '''
        self._change_secret(constants.PinType.USER, new_value)

    def change_puk(self, new_value: str) -> None:
        '''
        Changes the PUK on the card.

        Args:
            new_value (str): The new PUK value to set.

        Raises:
            InvalidStateError: If no secure channel is open, the PIN is not
                verified, or the card is not initialized.
            TypeError: If the new PUK is not a string.
            ValueError: If the new PUK is not 12 ASCII digits.
            APDUError: If the response status word is not 0x9000.
        '''
        self._change_secret(constants.PinType.PUK, new_value)

    def change_pairing_secret(self, new_value: str | bytes) -> None:
        '''
        Changes the pairing secret on the card.

        Args:
            new_value (str | bytes): The new pairing secret: 32 bytes, or a
                passphrase converted to them.

        Raises:
            InvalidStateError: If the card does not use Secure Channel V1, no
                secure channel is open, the PIN is not verified, or the card
                is not initialized.
            ValueError: If the new secret is bytes but not 32 of them.
            APDUError: If the response status word is not 0x9000.
        '''
        self._change_secret(constants.PinType.PAIRING, new_value)

    def _change_secret(
        self,
        pin_type: constants.PinType,
        new_value: str | bytes
    ) -> None:
        if pin_type == constants.PinType.PAIRING:
            check(self._state, Need.SECURE_CHANNEL_V1, 'A pairing secret')
        check(self._state, Need.SECURE_CHANNEL)
        check(self._state, Need.PIN_VERIFIED)
        self.send_secure_apdu(
            ins=constants.INS_CHANGE_SECRET,
            p1=pin_type.value,
            data=credentials.new_secret(pin_type, new_value)
        )

    @requires(Need.SECURE_CHANNEL)
    def unblock_pin(self, puk: str, new_pin: str) -> None:
        '''
        Unblocks the user PIN using the provided PUK and sets a new PIN.
        The card leaves the new PIN verified. After a wrong PUK the number
        of tries left is in ``puk_tries_left``.

        Args:
            puk (str): The PUK (12 digits).
            new_pin (str): The new PIN (6 digits).

        Raises:
            InvalidStateError: If no secure channel is open or the card is
                not initialized.
            TypeError: If the PUK or the new PIN is not a string.
            ValueError: If the PUK is not 12 ASCII digits or the new PIN
                not 6.
            WrongPUKError: If the PUK is wrong.
            PUKBlockedError: If the PUK has no tries left; it is a
                WrongPUKError.
            APDUError: If the card returns another error, such as 6985 while
                the PIN is not blocked.
        '''
        data = credentials.puk_and_pin(puk, new_pin)

        try:
            self._send_secret(
                constants.INS_UNBLOCK_PIN, data,
                WrongPUKError, PUKBlockedError)
        except WrongPUKError as error:
            self._state.puk_rejected(error.tries_left)
            raise
        except APDUError as error:
            # The card keeps its PIN state for both.
            if (error.sw != SW_PIN_NOT_BLOCKED
                    and not self._card_closed_its_channel(error)):
                self._state.pin_unverified()
            raise
        self._state.pin_unblocked()

    def _send_secret(
        self,
        ins: int,
        data: bytes,
        wrong: type[APDUError],
        blocked: type[APDUError]
    ) -> None:
        try:
            self.send_secure_apdu(ins=ins, data=data)
        except APDUError as error:
            mapped = credentials.wrong_secret(error, wrong, blocked)
            if mapped is error:
                raise
            raise mapped from error

    @requires(Need.SECURE_CHANNEL, Need.PIN_VERIFIED)
    def remove_key(self) -> None:
        '''
        Removes the current key from the card.

        Raises:
            InvalidStateError: If no secure channel is open, the PIN is not
                verified, or the card is not initialized.
            APDUError: If the response status word is not 0x9000.
        '''
        self.send_secure_apdu(ins=constants.INS_REMOVE_KEY)
        self._state.key_removed()

    @requires(Need.SECURE_CHANNEL, Need.PIN_VERIFIED)
    def store_data(
        self,
        data: bytes,
        slot: constants.StorageSlot | int = constants.StorageSlot.PUBLIC
    ) -> None:
        """
        Stores data on the card in the specified slot.

        NDEF data is the complete NDEF file, starting with its 2-byte length.
        From applet 3.2 it can be up to 512 bytes and is sent in chunks.

        Args:
            data (bytes): The data to store (max 127 bytes, or 512 bytes for
                NDEF from applet 3.2).
            slot (StorageSlot | int): Where to store the data (PUBLIC, NDEF,
                CASH); the int 0, 1 or 2 is read as the slot of that value.

        Raises:
            InvalidStateError: If no secure channel is open, the PIN is not
                verified, or the card is not initialized.
            ValueError: If the slot is not a StorageSlot or one of its
                values, or the data is too long.
            APDUError: If the response status word is not 0x9000.
        """
        slot = constants.StorageSlot(slot)
        for p2, chunk in storage.store_requests(
                data, slot, self._state.version):
            self.send_secure_apdu(
                ins=constants.INS_STORE_DATA, p1=slot, p2=p2, data=chunk)

    @requires(Need.SELECTED)
    def get_challenge(self, length: int) -> bytes:
        """
        Gets random bytes generated by the card.

        Applet 4.0 needs an open secure channel, but not an initialized
        card. Earlier applets that support the command also answer without
        a channel.

        Args:
            length (int): Number of bytes, 1 to 255; the card limits it to
                245 over Secure Channel V2 and 221 over V1.

        Returns:
            bytes: The random bytes.

        Raises:
            ValueError: If the length does not fit in P1.
            InvalidStateError: If the card is not selected, a 4.x card has
                no open secure channel, or the secure channel is lost (see
                ``open_secure_channel``).
            InvalidResponseError: If the card returns a different length.
            APDUError: If the card returns a failure status word.
        """
        if not 1 <= length <= 0xFF:
            raise ValueError('length must be between 1 and 255')

        # Only when closed: applet 4.0 answers in the channel also before INIT.
        if (
            not self._state.is_secure_channel_open
            and channel_version(self._state.version) == SecureChannelVersion.V2
        ):
            check(self._state, Need.SECURE_CHANNEL)
        response = self._send_secure_or_plain(
            ins=constants.INS_GET_CHALLENGE, p1=length)

        if len(response) != length:
            raise InvalidResponseError(
                f'Expected {length} random bytes, got {len(response)}')
        return response

    @requires(Need.SELECTED)
    def get_data(
        self,
        slot: constants.StorageSlot | int = constants.StorageSlot.PUBLIC
    ) -> bytes:
        """
        Gets the data on the card previously stored with the store data command
        in the specified slot.

        It is read through the secure channel when one is open, and in plain
        when none is open or lost, which applet 4.0 and later refuse with
        6985.

        NDEF data is the complete NDEF file, starting with its 2-byte length.
        From applet 4.0 it is read in segments until the whole file is
        received; earlier applets return at most the first 223 bytes.
        Through the secure channel applet 3.2 can fail with 6F00 on a file
        of more than 221 bytes, when the card's APDU buffer is under 262
        bytes; without a channel it answers.

        Args:
            slot (StorageSlot | int): Where to retrieve the data (PUBLIC, NDEF,
                CASH); the int 0, 1 or 2 is read as the slot of that value.

        Raises:
            InvalidStateError: If the card is not selected, a secure
                channel is open on a card that is not initialized, or the
                secure channel is lost (see ``open_secure_channel``).
            ValueError: If the slot is not a StorageSlot or one of its
                values.
            InvalidResponseError: If segmented NDEF data is malformed.
            APDUError: If the response status word is not 0x9000.
        """
        slot = constants.StorageSlot(slot)
        data = self._get_data(slot, 0)
        if (
            slot != constants.StorageSlot.NDEF
            or self._state.version < storage.SEGMENTED_NDEF_VERSION
        ):
            return data

        p2 = storage.ndef_next(data)
        while p2 is not None:
            segment = self._get_data(slot, p2)
            if not segment:
                raise InvalidResponseError(
                    "Card returned an empty NDEF segment")
            data += segment
            p2 = storage.ndef_next(data)
        return storage.ndef_file(data)

    def _get_data(self, slot: constants.StorageSlot, p2: int) -> bytes:
        if self._state.is_secure_channel_open:
            check(self._state, Need.INITIALIZED)
        return self._send_secure_or_plain(
            ins=constants.INS_GET_DATA, p1=slot, p2=p2)

    def export_key(
        self,
        derivation_option: constants.DerivationOption,
        public_only: bool,
        keypath: Optional[str] = None,
        make_current: bool = False
    ) -> ExportedKey:
        """
        Export a key from the card.

        Args:
            derivation_option: One of the derivation options
                (CURRENT, DERIVE, DERIVE_AND_MAKE_CURRENT).
            public_only: If True, only the public key will be returned.
            keypath: BIP32-style string (e.g. "m/44'/60'/0'/0/0"). If
                derivation_option is CURRENT, this can be omitted. It says
                where it starts: "m/0" at the master key, "../0" at the
                parent of the current key, "./0" or "0" at the current key.
                Applet 4.0 and later export from the master key only.
            make_current: If True, updates the card’s current key path
                (not on applet 4.0 and later, which keep no current key).

        Returns:
            ExportedKey: With public_only the public key, otherwise the
                private key: the card sends no public key with a private
                one.

        Raises:
            InvalidStateError: If a key is to be made current on a card that
                does not use Secure Channel V1, no secure channel is open,
                the PIN is not verified, or the card is not initialized.
            ValueError: If no keypath is given unless CURRENT, the keypath
                is not a valid path, or the path does not start at the
                master key on applet 4.0 and later.
            TypeError: If the keypath is not a string.
            APDUError: If the card returns a failure status word.
            InvalidResponseError: If the reply is malformed, has no 0xA1
                keypair template, lacks the key it returns, or holds a
                public key that is not 65 bytes or a private key or chain
                code that is not 32.
        """
        if (
            make_current
            or derivation_option == DerivationOption.DERIVE_AND_MAKE_CURRENT
        ):
            check(self._state, Need.SECURE_CHANNEL_V1, 'Making a key current')
        check(self._state, Need.SECURE_CHANNEL)
        check(self._state, Need.PIN_VERIFIED)
        export_option = (
            constants.KeyExportOption.PUBLIC_ONLY if public_only
            else constants.KeyExportOption.PRIVATE_AND_PUBLIC
        )
        return self._export(
            derivation_option, export_option, keypath, make_current)

    def export_current_key(self, public_only: bool = False) -> ExportedKey:
        """
        Exports the current key from the card.

        This is a convenience method that uses the CURRENT derivation option
        and does not require a keypath. On applet 4.0 and later, which keep
        no current key, this is the master key.

        Args:
            public_only (bool): If True, only the public key will be returned.

        Returns:
            ExportedKey: With public_only the public key, otherwise the
                private key: the card sends no public key with a private
                one.

        Raises:
            InvalidStateError: If no secure channel is open, the PIN is not
                verified, or the card is not initialized.
            APDUError: If the card returns a failure status word.
            InvalidResponseError: If the reply is malformed, has no 0xA1
                keypair template, lacks the key it returns, or holds a
                public key that is not 65 bytes or a private key or chain
                code that is not 32.
        """
        return self.export_key(
            derivation_option=constants.DerivationOption.CURRENT,
            public_only=public_only
        )

    @requires(Need.SECURE_CHANNEL, Need.PIN_VERIFIED)
    def export_extended_public_key(
        self,
        keypath: str
    ) -> ExportedKey:
        """
        Exports the public key at a path with its chain code, from which
        the public keys of its non-hardened children derive without the
        card.

        Args:
            keypath: BIP32-style string (e.g. "m/44'/60'/0'") of at least
                one component.

        Returns:
            ExportedKey: The public key and the chain code, without the
                private key.

        Raises:
            InvalidStateError: If no secure channel is open, the PIN is not
                verified, or the card is not initialized.
            ValueError: If the path has no component: the card gives no
                extended public key for the master key. Also for a path
                that is not valid, or does not start at the master key on
                applet 4.0 and later.
            TypeError: If the keypath is not a string.
            APDUError: If the card refuses the path, as it does for five or
                more components under m/43'/60'/1581'.
            InvalidResponseError: If the reply is malformed, has no 0xA1
                keypair template, lacks the public key or the chain code,
                or holds a public key that is not 65 bytes or a private key
                or chain code that is not 32.
        """
        return self._export(
            DerivationOption.DERIVE,
            constants.KeyExportOption.EXTENDED_PUBLIC,
            keypath,
            False
        )

    def _export(
        self,
        derivation_option: DerivationOption,
        export_option: constants.KeyExportOption,
        keypath: Optional[str],
        make_current: bool
    ) -> ExportedKey:
        p1, data = export_key.request(
            derivation_option,
            export_option,
            keypath,
            make_current,
            channel_version(self._state.version)
        )
        response = self.send_secure_apdu(
            ins=constants.INS_EXPORT_KEY,
            p1=p1,
            p2=export_option,
            data=data
        )
        return ExportedKey.parse(response, export_option)

    def sign(
        self,
        digest: bytes,
        algorithm: SigningAlgorithm = SigningAlgorithm.ECDSA_SECP256K1,
        tweak: Optional[bytes] = None
    ) -> SignatureResult:
        """
        Sign using the currently loaded keypair; on applet 4.0, which has
        no current key, the master key.
        Requires PIN verification and secure channel.

        Args:
            digest (bytes): 32-byte hash to sign
            algorithm (SigningAlgorithm): ECDSA_SECP256K1 (default) or, on
                applet 4.0, SCHNORR_BIP340.
            tweak (Optional[bytes]): 32-byte Schnorr tweak; zeros if omitted.

        Returns:
            SignatureResult: The signature, its algorithm, the public key
                and, for ECDSA, the recovery ID.

        Raises:
            InvalidStateError: If no secure channel is open, a Schnorr
                signature is asked for before applet 4.0, the PIN is not
                verified, or the card is not initialized.
            NotImplementedError: If the algorithm is neither
                ECDSA_SECP256K1 nor SCHNORR_BIP340.
            ValueError: If the digest or tweak is not 32 bytes, or a tweak
                is given for ECDSA.
            APDUError: If the card returns an error (e.g., SW=0x6985).
            InvalidResponseError: If the reply is malformed, holds another
                kind of signature than asked for, or gives no public key or
                recovery ID for the signature.
        """
        return self._sign(
            digest, DerivationOption.CURRENT, algorithm, tweak=tweak)

    def sign_with_path(
        self,
        digest: bytes,
        path: str,
        make_current: bool = False,
        algorithm: SigningAlgorithm = SigningAlgorithm.ECDSA_SECP256K1,
        tweak: Optional[bytes] = None
    ) -> SignatureResult:
        """
        Sign using a derived keypath. Optionally updates the current path.

        Args:
            digest (bytes): 32-byte hash to sign
            path (str): BIP-32-style path (e.g. "m/44'/60'/0'/0/0"); "m" is
                the master key. "../0" starts at the parent of the current
                key, "./0" or "0" at the current key. Applet 4.0 and later
                sign from the master key only.
            make_current (bool): whether to update current path on card
                (not supported by applet 4.0)
            algorithm (SigningAlgorithm): ECDSA_SECP256K1 (default) or, on
                applet 4.0, SCHNORR_BIP340.
            tweak (Optional[bytes]): 32-byte Schnorr tweak; zeros if omitted.

        Returns:
            SignatureResult: The signature, its algorithm, the public key
                and, for ECDSA, the recovery ID.

        Raises:
            InvalidStateError: If make_current is set on applet 4.0 or
                later, no secure channel is open, a Schnorr signature is
                asked for before applet 4.0, the PIN is not verified, or
                the card is not initialized.
            NotImplementedError: If the algorithm is neither
                ECDSA_SECP256K1 nor SCHNORR_BIP340.
            ValueError: If the digest or tweak is not 32 bytes, a tweak is
                given for ECDSA, the path is empty or invalid, or the path
                does not start at the master key on applet 4.0 and later.
            TypeError: If the path is not a string.
            APDUError: If the card returns an error (e.g., SW=0x6985).
            InvalidResponseError: If the reply is malformed, holds another
                kind of signature than asked for, or gives no public key or
                recovery ID for the signature.
        """
        p1 = (
            DerivationOption.DERIVE_AND_MAKE_CURRENT
            if make_current else DerivationOption.DERIVE
        )
        return self._sign(digest, p1, algorithm, path=path, tweak=tweak)

    def sign_pinless(
        self,
        digest: bytes
    ) -> SignatureResult:
        """
        Sign using the predefined PIN-less path.
        Does not require a PIN or a secure channel: with none open or lost,
        SIGN is sent unencrypted; with one open, through it. Applet 4.0 and
        later have no PIN-less path.

        Args:
            digest (bytes): 32-byte hash to sign

        Returns:
            SignatureResult: The signature, its algorithm, the public key
                and, for ECDSA, the recovery ID.

        Raises:
            ValueError: If the digest is not 32 bytes.
            APDUError: If no PIN-less path is set.
            InvalidStateError: If the card does not use Secure Channel V1,
                the secure channel is lost (see ``open_secure_channel``), or
                the card is not initialized.
            InvalidResponseError: If the reply is malformed or gives no
                public key or recovery ID for the signature.
        """
        return self._sign(digest, DerivationOption.PINLESS)

    def _sign(
        self,
        digest: bytes,
        option: DerivationOption,
        algorithm: SigningAlgorithm = SigningAlgorithm.ECDSA_SECP256K1,
        path: Optional[str] = None,
        tweak: Optional[bytes] = None
    ) -> SignatureResult:
        pinless = option == DerivationOption.PINLESS
        if pinless:
            check(self._state, Need.SECURE_CHANNEL_V1, 'PIN-less signing')
            check(self._state, Need.SECURE_CHANNEL_NOT_LOST)
        elif option == DerivationOption.DERIVE_AND_MAKE_CURRENT:
            check(self._state, Need.SECURE_CHANNEL_V1, 'Making a key current')
        if not pinless:
            check(self._state, Need.SECURE_CHANNEL)
        version = channel_version(self._state.version)
        tweak = sign.arguments(digest, algorithm, tweak, version)
        if not pinless:
            check(self._state, Need.PIN_VERIFIED)
        check(self._state, Need.INITIALIZED)

        p1, data = sign.request(digest, option, path, tweak, version)
        response = self._send_secure_or_plain(
            ins=constants.INS_SIGN, p1=p1, p2=algorithm, data=data)
        return SignatureResult.parse(response, digest, algorithm)

    @requires(Need.SECURE_CHANNEL, Need.PIN_VERIFIED)
    def load_key(
        self,
        key_type: constants.LoadKeyType,
        public_key: Optional[bytes] = None,
        private_key: Optional[bytes] = None,
        chain_code: Optional[bytes] = None,
        bip39_seed: Optional[bytes] = None
    ) -> bytes:
        """
        Load a key into the card for signing purposes.

        Args:
            key_type: Key type
            public_key: Optional 65-byte ECC public key of the private key
                (tag 0x80).
            private_key: 32-byte ECC private key (tag 0x81), for key_type
                ECC and EXTENDED_ECC.
            chain_code: 32-byte chain code (tag 0x82), for key_type
                EXTENDED_ECC only, which needs it.
            bip39_seed: 16 to 64-byte binary seed (only for key_type
                BIP39_SEED, or LEE_SEED to also derive the LEE keys on
                applet 4.0).

        Returns:
            UID of the loaded key (SHA-256 of public key).

        Raises:
            InvalidStateError: If no secure channel is open, the PIN is not
                verified, or the card is not initialized.
            ValueError: If an argument does not fit the key type or has the
                wrong length, or the public key is not the private key's.
            APDUError: If the response status word is not 0x9000.
        """
        data = load_key.request(
            key_type, public_key, private_key, chain_code, bip39_seed)
        key_uid = self.send_secure_apdu(
            ins=constants.INS_LOAD_KEY,
            p1=key_type,
            data=data
        )
        self._state.key_loaded(key_type == constants.LoadKeyType.LEE_SEED)
        return key_uid

    @requires(Need.SECURE_CHANNEL, Need.PIN_VERIFIED, Need.APPLET_4)
    def export_lee(self, path: str = 'm') -> LeeKeys:
        """
        Export the LEE keys at a path. Needs applet 4.0 in LEE mode.

        Args:
            path (str): Key path from the master key, e.g.
                "m/44'/60'". Defaults to the master keys.

        Returns:
            LeeKeys: ASK, NSK, VSK_D and VSK_Z.

        Raises:
            InvalidStateError: If no secure channel is open, the PIN is not
                verified, the card is not initialized, or the applet is
                older than 4.0.
            ValueError: If the path is invalid or does not start at the
                master key.
            TypeError: If the path is not a string.
            InvalidResponseError: If the reply is malformed, or a key is
                missing or not 32 bytes.
            APDUError: If the card returns a failure status word.
        """
        key_path = KeyPath(path, from_master=True)

        response = self.send_secure_apdu(
            ins=constants.INS_EXPORT_LEE,
            data=key_path.data
        )
        return LeeKeys.parse(response)

    @requires(Need.SECURE_CHANNEL, Need.PIN_VERIFIED, Need.APPLET_4)
    def export_bip85(self, path: str, length: int) -> bytes:
        """
        Export BIP-85 entropy derived from the loaded key. Needs applet 4.0.

        Args:
            path (str): Path starting with "m/83696968'", every component
                hardened, e.g. "m/83696968'/0'/0'".
            length (int): Number of entropy bytes, 1 to 64.

        Returns:
            bytes: The entropy.

        Raises:
            InvalidStateError: If no secure channel is open, the PIN is not
                verified, the card is not initialized, or the applet is
                older than 4.0.
            ValueError: If the length is out of range or the path is
                invalid or does not start at the master key.
            TypeError: If the path is not a string.
            InvalidResponseError: If the card returns a different length.
            APDUError: If the card returns a failure status word.
        """
        if not 1 <= length <= 64:
            raise ValueError('length must be between 1 and 64')

        key_path = KeyPath(path, from_master=True)

        response = self.send_secure_apdu(
            ins=constants.INS_EXPORT_BIP85,
            p1=length,
            data=key_path.data
        )
        if len(response) != length:
            raise InvalidResponseError(
                f'Expected {length} entropy bytes, got {len(response)}')
        return response

    @requires(Need.SECURE_CHANNEL, Need.PIN_VERIFIED, Need.APPLET_4)
    def ecdh(self, public_key: bytes, path: str) -> bytes:
        """
        Compute an ECDH shared secret with the key at a path. Needs applet
        4.0. The result is a raw secret; apply the protocol's KDF to it.

        Args:
            public_key (bytes): The peer's public key: a 65-byte
                uncompressed point, a 33-byte compressed point or a 32-byte
                x-only key as Nostr uses.
            path (str): Path under "m/44'/1237'" (NIP-44) or
                "m/43'/60'/1581'" (EIP-1581), at least 5 levels deep.

        Returns:
            bytes: The 32-byte X coordinate of the shared point.

        Raises:
            InvalidStateError: If no secure channel is open, the PIN is not
                verified, the card is not initialized, or the applet is
                older than 4.0.
            ValueError: If the public key is not a curve point in one of
                those encodings, or the path is invalid or does not start
                at the master key.
            TypeError: If the path is not a string.
            InvalidResponseError: If the card returns a different length.
            APDUError: If the card returns a failure status word.
        """
        peer = uncompressed_public_key(public_key)

        key_path = KeyPath(path, from_master=True)

        response = self.send_secure_apdu(
            ins=constants.INS_ECDH,
            p1=DerivationOption.DERIVE,
            data=peer + key_path.data
        )
        if len(response) != 32:
            raise InvalidResponseError(
                f'Expected a 32-byte shared secret, got {len(response)}')
        return response

    @requires(Need.SECURE_CHANNEL_V1, Need.SECURE_CHANNEL, Need.PIN_VERIFIED)
    def set_pinless_path(self, path: str) -> None:
        """
        Set a PIN-less path on the card. Allows signing without PIN/auth if the
        current derived key matches this path.

        Args:
            path (str): BIP-32-style path from the master key (e.g.,
                        "m/44'/60'/0'/0/0"). An empty string disables the
                        pinless path.

        Raises:
            InvalidStateError: If the card does not use Secure Channel V1, no
                secure channel is open, the PIN is not verified, or the card
                is not initialized.
            ValueError: If the path does not start at the master key or is
                not a valid path.
            TypeError: If the path is not a string.
            APDUError: If the card rejects the path.
        """
        keypath = KeyPath(path, from_master=True, allow_empty=True)
        self.send_secure_apdu(
            ins=constants.INS_SET_PINLESS_PATH, data=keypath.data)

    @requires(Need.SECURE_CHANNEL)
    def generate_mnemonic(self, checksum_size: int = 6) -> list[int]:
        """
        Generate a BIP39 mnemonic using the card's RNG.

        Args:
            checksum_size (int): Number of checksum bits
                (between 4 and 8 inclusive).

        Returns:
            List[int]: List of integers (0-2047) corresponding to wordlist
                indexes.

        Raises:
            InvalidStateError: If no secure channel is open or the card is not
                initialized.
            ValueError: If the checksum size is outside the allowed range.
            APDUError: If the card rejects the request.
            InvalidResponseError: If the reply has an odd number of bytes.
        """
        if not (4 <= checksum_size <= 8):
            raise ValueError("Checksum size must be between 4 and 8")

        response = self.send_secure_apdu(
            ins=constants.INS_GENERATE_MNEMONIC,
            p1=checksum_size
        )

        if len(response) % 2 != 0:
            raise InvalidResponseError(
                "Response must contain an even number of bytes")

        return [
            (response[i] << 8) | response[i + 1]
            for i in range(0, len(response), 2)
        ]

    @requires(Need.SECURE_CHANNEL_V1, Need.SECURE_CHANNEL, Need.PIN_VERIFIED)
    def derive_key(self, path: str) -> None:
        """
        Make the key at the path current for subsequent SIGN and EXPORT
        KEY commands. Applet 4.0 and later keep no current key: there
        every call names its path.

        Args:
            path (str): BIP-32-style path (e.g., "m/44'/60'/0'/0/0") or
                        "../0/1" (parent) or "./0" (current). "m" makes
                        the master key current.

        Raises:
            InvalidStateError: If the card does not use Secure Channel V1, no
                secure channel is open, the PIN is not verified, or the card
                is not initialized.
            ValueError: If the path is not a valid path.
            TypeError: If the path is not a string.
            APDUError: If the derivation fails or the format is invalid.
        """
        keypath = KeyPath(path)
        self.send_secure_apdu(
            ins=constants.INS_DERIVE_KEY,
            p1=keypath.source,
            data=keypath.data
        )

    def send_raw_apdu(self, apdu: bytes) -> APDUResponse:
        '''
        Sends a complete APDU and returns the raw response.

        Returns:
            APDUResponse: The response data and status word.
        '''
        return self.transport.send_apdu(apdu)

    def send_apdu(
        self,
        ins: int,
        p1: int = 0x00,
        p2: int = 0x00,
        data: bytes = b'',
        cla: Optional[int] = None
    ) -> bytes:
        if cla is None:
            cla = constants.CLA_PROPRIETARY

        return response_data(
            self.transport.send_apdu(command(cla, ins, p1, p2, data)))

    def send_secure_apdu(
        self,
        ins: int,
        p1: int = 0x00,
        p2: int = 0x00,
        data: bytes = b''
    ) -> bytes:
        '''
        Sends a command through the open secure channel.

        A transport error, or a reply that does not verify, closes the
        session while the card may still hold its channel:
        ``state.is_secure_channel_lost`` is then true (see
        ``open_secure_channel``). A plain 6982 answer comes from a card
        that reset its channel first, as applets 3.2 and 4.x do for a
        command whose MAC or tag does not verify: the session closes and
        no channel is lost, so the commands that go plain without a
        channel are sent plain.

        Returns:
            bytes: The response data.

        Raises:
            SecureChannelNotOpenError: If no secure channel is open;
                nothing is sent.
            ValueError: If the data is too long for the channel.
            APDUError: If the card returns a failure status word, in the
                channel or plain. A plain 6982 closes the session and leaves
                no channel lost; another plain one on Secure Channel V2
                closes the session and leaves the channel lost.
            InvalidResponseError: If the reply does not verify; the session
                is closed.
        '''
        session = self._state.session
        if session is None or not session.is_open:
            raise SecureChannelNotOpenError(
                'Secure channel not established')

        apdu = session.wrap(ins, p1, p2, data)
        try:
            response = self.send_raw_apdu(apdu)
        except BaseException:
            # The card may have run the command, so the session is out of step.
            session.close()
            raise
        if response.status_word == constants.SW_SECURITY_STATUS_NOT_SATISFIED:
            # The applets answer it plain only after resetting their channel.
            session.close()
            self._state.channel_reset()
            raise APDUError(response.status_word)
        return session.unwrap(response)

    def _card_closed_its_channel(self, error: APDUError) -> bool:
        '''Whether send_secure_apdu raised this for a plain 6982.'''
        return (
            error.sw == constants.SW_SECURITY_STATUS_NOT_SATISFIED
            and not self._state.is_secure_channel_open
            and not self._state.is_secure_channel_lost
        )

    def _send_secure_or_plain(
        self,
        ins: int,
        p1: int = 0x00,
        p2: int = 0x00,
        data: bytes = b''
    ) -> bytes:
        '''
        Sends a command through the secure channel when one is open, and
        plain otherwise.

        Raises:
            InvalidStateError: If the secure channel is lost.
            APDUError: If the card returns a failure status word.
            InvalidResponseError: If a secured reply does not verify.
        '''
        if self._state.is_secure_channel_open:
            return self.send_secure_apdu(ins=ins, p1=p1, p2=p2, data=data)
        check(self._state, Need.SECURE_CHANNEL_NOT_LOST)
        return self.send_apdu(ins=ins, p1=p1, p2=p2, data=data)
