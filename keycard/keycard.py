from types import TracebackType
from typing import Iterable, Optional, Union

from . import constants
from . import commands
from .apdu import APDUResponse
from .constants import DerivationOption, PairingMode, SigningAlgorithm
from .card_interface import CardInterface
from .card_state import CardState
from .exceptions import (
    APDUError,
    InvalidStateError,
    PINBlockedError,
    WrongPINError,
    WrongPUKError,
)
from .parsing.application_info import ApplicationInfo
from .parsing.exported_key import ExportedKey
from .parsing.lee_keys import LeeKeys
from .parsing.signature_result import SignatureResult
from .pairing import Pairing
from .transport import Transport
from .secure_channel import (
    SecureChannel,
    SecureChannelVersion,
    channel_version,
)

SW_PIN_NOT_BLOCKED = 0x6985


class KeyCard(CardInterface):
    '''
    High-level interface for interacting with a Keycard device.

    This class provides convenient methods to manage pairing, secure channels,
    and card operations.
    '''

    def __init__(
        self,
        transport: Optional[Transport] = None,
        ca_public_keys: Optional[Iterable[bytes]] = None,
        trusted_identity_keys: Optional[Iterable[bytes]] = None
    ):
        '''
        Initializes the KeyCard interface.

        Args:
            transport (Transport): Instance used for APDU communication.
            ca_public_keys: Keycard CA public keys trusted to sign Identity
                Certificates. Defaults to the official Keycard CA.
            trusted_identity_keys: Card Identity Keys trusted even without a
                certificate from a trusted CA.
        '''
        self.transport = transport if transport else Transport()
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
        if self.transport:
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
        since; ``is_secure_channel_open`` tells whether it is open.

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

    def _require_secure_channel_v1(self, operation: str) -> None:
        version = self.secure_channel_version
        if version is not None and version != SecureChannelVersion.V1:
            raise InvalidStateError(f'{operation} requires Secure Channel V1')

    def select(self) -> 'ApplicationInfo':
        '''
        Selects the Keycard applet and retrieves application metadata.

        Selecting the applet closes any secure channel on the card, so the
        session and PIN state are reset.

        Returns:
            ApplicationInfo: The card's application information.
        '''
        info = commands.select(self)
        self._state.selected(info)
        return info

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
            pairing_secret: The pairing secret (Secure Channel V1 only).
            pin_retries (int): PIN attempts, 2 to 10 on Secure Channel V1
                and 2 to 6 on V2 (default 3).
            puk_retries (int): PUK attempts, 3 to 12 (default 5).
            alt_pin (str): Optional 6-digit Alternate PIN.

        Raises:
            ValueError: If the pairing secret is missing on V1, given on V2,
                or a parameter is out of range.
        '''
        commands.init(
            self,
            pin,
            puk,
            pairing_secret,
            pin_retries=pin_retries,
            puk_retries=puk_retries,
            alt_pin=alt_pin,
        )
        self._state.initialized()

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
            InvalidStateError: If the applet is 4.0 or later.
        '''
        return commands.ident(self, challenge)

    def open_secure_channel(self) -> None:
        '''
        Opens a secure session with the card.

        Secure Channel V1 cards use ``pairing`` (set by ``pair()`` or
        assigned) and run MUTUALLY AUTHENTICATE. Secure Channel V2 cards need
        an Identity Certificate signed by one of ``ca_public_keys``, or an
        Identity Key in ``trusted_identity_keys``.

        A session that was open ends, also when this raises.

        Raises:
            InvalidStateError: If a V1 card has no pairing.
            UntrustedCardError: If a V2 card is not trusted.
            InvalidResponseError: If the handshake does not verify.
        '''
        try:
            session = commands.open_secure_channel(self)
        except BaseException:
            # The card drops the channel it had, also when the handshake fails.
            self._state.channel_open_failed()
            raise
        self._state.channel_opened(session)

    def mutually_authenticate(self) -> None:
        '''
        Performs mutual authentication between host and card.

        Raises:
            APDUError: If the authentication fails.
            InvalidStateError: If the card does not use Secure Channel V1.
        '''
        self._require_secure_channel_v1('Mutual authentication')
        commands.mutually_authenticate(self)

    def pair(
        self,
        shared_secret: bytes,
        pairing_mode: PairingMode = PairingMode.ANY
    ) -> Pairing:
        '''
        Pairs with the card using an ECDH-derived shared secret.

        Args:
            shared_secret (bytes): 32-byte ECDH shared secret.

        The pairing is stored in ``pairing`` for ``open_secure_channel``.

        Returns:
            Pairing: The pairing slot and key.

        Raises:
            InvalidStateError: If the card does not use Secure Channel V1.
        '''
        self._require_secure_channel_v1('Pairing')
        pairing = Pairing(*commands.pair(self, shared_secret, pairing_mode))
        self._state.paired(pairing)
        return pairing

    def verify_pin(self, pin: str) -> bool:
        '''
        Verifies the user PIN with the card.

        Args:
            pin (str): The user-entered PIN.

        A failed attempt also clears a previous verification, as it does on
        the card. After a wrong PIN the number of tries left is in
        ``pin_tries_left``, which is None until then and after a right PIN.

        Returns:
            bool: True if PIN is valid, False if it is wrong and the card
                allows more tries.

        Raises:
            PINBlockedError: If the PIN has no tries left.
        '''
        try:
            commands.verify_pin(self, pin.encode('utf-8'))
        except PINBlockedError:
            self._state.pin_rejected(0)
            raise
        except WrongPINError as error:
            self._state.pin_rejected(error.tries_left)
            return False
        except BaseException:
            self._state.pin_unverified()
            raise
        self._state.pin_verified()
        return True

    @property
    def status(self) -> dict[str, int | bool] | list[int]:
        '''
        Retrieves the application status using the secure session.

        Returns:
            dict: A dictionary with:
                - pin_retry_count (int)
                - puk_retry_count (int)
                - has_master_key (bool): whether a key is loaded; whether
                  the card is initialized is ``is_initialized``

        Raises:
            InvalidStateError: If the secure session is not open.
        '''
        if self._state.session is None:
            raise InvalidStateError('Secure session not established')

        return commands.get_status(self)

    @property
    def get_key_path(self) -> dict[str, int | bool] | list[int]:
        '''
        Returns the current key derivation path from the card. Applet 4.0
        and later keep no current key, so this raises InvalidStateError
        there.

        Returns:
            list of int: List of 32-bit integers representing the key path.

        Raises:
            InvalidStateError: If the secure session is not open.
        '''
        if self._state.session is None:
            raise InvalidStateError('Secure session not established')

        self._require_secure_channel_v1('The current key path')
        return commands.get_status(self, key_path=True)

    def unpair(self, index: int) -> None:
        '''
        Removes a pairing slot from the card.

        Args:
            index (int): Index of the pairing slot to remove.

        Raises:
            InvalidStateError: If the card does not use Secure Channel V1.
        '''
        self._require_secure_channel_v1('Unpairing')
        commands.unpair(self, index)
        self._state.unpaired(index)

    def factory_reset(self) -> None:
        '''
        Sends the FACTORY_RESET command to the card.

        The card closes any secure channel, forgets its credentials and drops
        every pairing, so the session, PIN, initialization state, pairing
        and LEE Mode are reset.

        Raises:
            APDUError: If the card returns a failure status word.
        '''
        commands.factory_reset(self)
        self._state.factory_reset_done()

    def generate_key(self) -> bytes:
        '''
        Generates a new key on the card and returns the key UID.

        Returns:
            bytes: Key UID (SHA-256 of the public key)

        Raises:
            APDUError: If the response status word is not 0x9000
        '''
        key_uid = commands.generate_key(self)
        self._state.key_generated()
        return key_uid

    def change_pin(self, new_value: str) -> None:
        '''
        Changes the user PIN on the card.

        Args:
            new_value (str): The new PIN value to set.

        Raises:
            ValueError: If input format is invalid.
            APDUError: If the response status word is not 0x9000.
        '''
        commands.change_secret(self, new_value, constants.PinType.USER)

    def change_puk(self, new_value: str) -> None:
        '''
        Changes the PUK on the card.

        Args:
            new_value (str): The new PUK value to set.

        Raises:
            ValueError: If input format is invalid.
            APDUError: If the response status word is not 0x9000.
        '''
        commands.change_secret(self, new_value, constants.PinType.PUK)

    def change_pairing_secret(self, new_value: str | bytes) -> None:
        '''
        Changes the pairing secret on the card.

        Args:
            new_value (str): The new pairing secret value to set.

        Raises:
            ValueError: If input format is invalid.
            APDUError: If the response status word is not 0x9000.
            InvalidStateError: If the card does not use Secure Channel V1.
        '''
        self._require_secure_channel_v1('A pairing secret')
        commands.change_secret(self, new_value, constants.PinType.PAIRING)

    def unblock_pin(self, puk: str | bytes, new_pin: str | bytes) -> None:
        '''
        Unblocks the user PIN using the provided PUK and sets a new PIN.
        The card leaves the new PIN verified. After a wrong PUK the number
        of tries left is in ``puk_tries_left``.

        Args:
            puk (str | bytes): The PUK (12 digits).
            new_pin (str | bytes): The new PIN (6 digits).

        Raises:
            ValueError: If the format is invalid.
            WrongPUKError: If the PUK is wrong.
            PUKBlockedError: If the PUK has no tries left; it is a
                WrongPUKError.
            APDUError: If the card returns another error, such as 6985 while
                the PIN is not blocked.
        '''
        if isinstance(puk, str):
            puk = puk.encode("utf-8")
        if isinstance(new_pin, str):
            new_pin = new_pin.encode("utf-8")

        try:
            commands.unblock_pin(self, puk + new_pin)
        except WrongPUKError as error:
            self._state.puk_rejected(error.tries_left)
            raise
        except APDUError as error:
            # The card answers this while the PIN is not blocked.
            if error.sw != SW_PIN_NOT_BLOCKED:
                self._state.pin_unverified()
            raise
        self._state.pin_unblocked()

    def remove_key(self) -> None:
        '''
        Removes the current key from the card.

        Raises:
            APDUError: If the response status word is not 0x9000.
        '''
        commands.remove_key(self)
        self._state.key_removed()

    def store_data(
        self,
        data: bytes,
        slot: constants.StorageSlot = constants.StorageSlot.PUBLIC
    ) -> None:
        """
        Stores data on the card in the specified slot.

        NDEF data is the complete NDEF file, starting with its 2-byte length.

        Args:
            data (bytes): The data to store (max 127 bytes, or 512 bytes for
                NDEF from applet 3.2).
            slot (StorageSlot): Where to store the data (PUBLIC, NDEF, CASH)

        Raises:
            ValueError: If the data is too long.
        """
        commands.store_data(self, data, slot)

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
            InvalidStateError: If a 4.x card has no open secure channel.
        """
        return commands.get_challenge(self, length)

    def get_data(
        self,
        slot: constants.StorageSlot = constants.StorageSlot.PUBLIC
    ) -> bytes:
        """
        Gets the data on the card previously stored with the store data command
        in the specified slot.

        NDEF data is the complete NDEF file, starting with its 2-byte length.
        Applets before 4.0 return at most the first 223 bytes.

        Args:
            slot (StorageSlot): Where to retrieve the data (PUBLIC, NDEF, CASH)

        Raises:
            InvalidResponseError: If segmented NDEF data is malformed.
        """
        return commands.get_data(self, slot)

    def export_key(
        self,
        derivation_option: constants.DerivationOption,
        public_only: bool,
        keypath: Optional[Union[str, bytes, bytearray]] = None,
        make_current: bool = False,
        source: constants.DerivationSource = constants.DerivationSource.MASTER
    ) -> ExportedKey:
        """
        Export a key from the card.

        This is a proxy for :func:`keycard.commands.export_key`, provided here
        for convenience.

        Args:
            derivation_option: One of the derivation options
                (CURRENT, DERIVE, DERIVE_AND_MAKE_CURRENT).
            public_only: If True, only the public key will be returned.
            keypath: BIP32-style string (e.g. "m/44'/60'/0'/0/0") or packed
                bytes. If derivation_option is CURRENT, this can be omitted.
                A string says where it starts: "m/0" at the master key,
                "../0" at the parent of the current key, "./0" or "0" at
                the current key. Applet 4.0 and later export from the
                master key only.
            make_current: If True, updates the card’s current derivation path
                (not on applet 4.0 and later, which keep no current key).
            source: Where a path in bytes starts: MASTER, PARENT, or
                CURRENT.

        Returns:
            ExportedKey: An object containing the public key, and optionally
                the private key and chain code.

        Raises:
            InvalidStateError: If a key is to be made current on applet 4.0
                or later.

        See Also:
            - :func:`keycard.commands.export_key` - for the lower-level
                implementation
            - :class:`keycard.types.ExportedKey` - return value
                structure
        """
        if (
            make_current
            or derivation_option == DerivationOption.DERIVE_AND_MAKE_CURRENT
        ):
            self._require_secure_channel_v1('Making a key current')
        return commands.export_key(
            self,
            derivation_option=derivation_option,
            public_only=public_only,
            keypath=keypath,
            make_current=make_current,
            source=source
        )

    def export_current_key(self, public_only: bool = False) -> ExportedKey:
        """
        Exports the current key from the card.

        This is a convenience method that uses the CURRENT derivation option
        and does not require a keypath. On applet 4.0 and later, which keep
        no current key, this is the master key.

        Args:
            public_only (bool): If True, only the public key will be returned.

        Returns:
            ExportedKey: An object containing the public key, and optionally
                the private key and chain code.
        """
        return self.export_key(
            derivation_option=constants.DerivationOption.CURRENT,
            public_only=public_only
        )

    def export_extended_public_key(
        self,
        keypath: Union[str, bytes, bytearray]
    ) -> ExportedKey:
        """
        Exports the public key at a path with its chain code, from which
        the public keys of its non-hardened children derive without the
        card.

        Args:
            keypath: BIP32-style string (e.g. "m/44'/60'/0'") or packed
                bytes, of at least one component.

        Returns:
            ExportedKey: The public key and the chain code.

        Raises:
            ValueError: If the path has no component: the card gives no
                extended public key for the master key.
            APDUError: If the card refuses the path, as it does for five or
                more components under m/43'/60'/1581'.
        """
        return commands.export_extended_public_key(self, keypath)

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
            SignatureResult: Parsed signature result, including the signature
                (DER or raw), algorithm, and optional recovery ID or
                public key.
        """
        return commands.sign(
            self, digest, DerivationOption.CURRENT, algorithm, tweak=tweak)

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
                the master key
            make_current (bool): whether to update current path on card
                (not supported by applet 4.0)
            algorithm (SigningAlgorithm): ECDSA_SECP256K1 (default) or, on
                applet 4.0, SCHNORR_BIP340.
            tweak (Optional[bytes]): 32-byte Schnorr tweak; zeros if omitted.

        Returns:
            SignatureResult: Parsed signature result, including the signature
                (DER or raw), algorithm, and optional recovery ID or
                public key.

        Raises:
            InvalidStateError: If make_current is set on applet 4.0 or
                later.
        """
        if make_current:
            self._require_secure_channel_v1('Making a key current')
        p1 = (
            DerivationOption.DERIVE_AND_MAKE_CURRENT
            if make_current else DerivationOption.DERIVE
        )
        return commands.sign(
            self, digest, p1, algorithm, derivation_path=path, tweak=tweak)

    def sign_pinless(
        self,
        digest: bytes
    ) -> SignatureResult:
        """
        Sign using the predefined PIN-less path.
        Does not require secure channel or PIN. Applet 4.0 and later have
        no PIN-less path.

        Args:
            digest (bytes): 32-byte hash to sign

        Returns:
            SignatureResult: Parsed signature result, including the signature
                (DER or raw), algorithm, and optional recovery ID or
                public key.

        Raises:
            APDUError: if no PIN-less path is set
            InvalidStateError: If the card does not use Secure Channel V1.
        """
        self._require_secure_channel_v1('PIN-less signing')
        return commands.sign(self, digest, DerivationOption.PINLESS)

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
            ValueError: If an argument does not fit the key type or has the
                wrong length, or the public key is not the private key's.
        """
        key_uid = commands.load_key(
            self,
            key_type=key_type,
            public_key=public_key,
            private_key=private_key,
            chain_code=chain_code,
            bip39_seed=bip39_seed
        )
        self._state.key_loaded(key_type == constants.LoadKeyType.LEE_SEED)
        return key_uid

    def export_lee(self, path: str = 'm') -> LeeKeys:
        """
        Export the LEE keys at a path. Needs applet 4.0 in LEE mode.

        Args:
            path (str): Derivation path from the master key, e.g.
                "m/44'/60'". Defaults to the master keys.

        Returns:
            LeeKeys: ASK, NSK, VSK_D and VSK_Z.
        """
        return commands.export_lee(self, path)

    def export_bip85(self, path: str, length: int) -> bytes:
        """
        Export BIP-85 entropy derived from the loaded key. Needs applet 4.0.

        Args:
            path (str): Path starting with "m/83696968'", every component
                hardened, e.g. "m/83696968'/0'/0'".
            length (int): Number of entropy bytes, 1 to 64.

        Returns:
            bytes: The entropy.
        """
        return commands.export_bip85(self, path, length)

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
        """
        return commands.ecdh(self, public_key, path)

    def set_pinless_path(self, path: str) -> None:
        """
        Set a PIN-less path on the card. Allows signing without PIN/auth if the
        current derived key matches this path.

        Args:
            path (str): BIP-32-style path from the master key (e.g.,
                        "m/44'/60'/0'/0/0"). An empty string disables the
                        pinless path.

        Raises:
            ValueError: If the path does not start at the master key.
            InvalidStateError: If the card does not use Secure Channel V1.
        """
        self._require_secure_channel_v1('A PIN-less path')
        commands.set_pinless_path(self, path)

    def generate_mnemonic(self, checksum_size: int = 6) -> list[int]:
        """
        Generate a BIP39 mnemonic using the card's RNG.

        Args:
            checksum_size (int): Number of checksum bits
                (between 4 and 8 inclusive).

        Returns:
            List[int]: List of integers (0-2047) corresponding to wordlist
                indexes.
        """
        return commands.generate_mnemonic(self, checksum_size)

    def derive_key(self, path: str = '') -> None:
        """
        Set the derivation path for subsequent SIGN and EXPORT KEY commands.
        Applet 4.0 and later keep no current key: there every call names
        its path.

        Args:
            path (str): BIP-32-style path (e.g., "m/44'/60'/0'/0/0") or
                        "../0/1" (parent) or "./0" (current).

        Raises:
            InvalidStateError: If the card does not use Secure Channel V1.
        """
        self._require_secure_channel_v1('Deriving the current key')
        commands.derive_key(self, path)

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

        response: APDUResponse = self.transport.send_apdu(
            bytes([cla, ins, p1, p2, len(data)]) + data
        )

        if response.status_word != constants.SW_SUCCESS:
            raise APDUError(response.status_word)

        return bytes(response.data)

    def send_secure_apdu(
        self,
        ins: int,
        p1: int = 0x00,
        p2: int = 0x00,
        data: bytes = b''
    ) -> bytes:
        session = self._state.session
        if session is None or not session.is_open:
            raise InvalidStateError('Secure channel not established')

        apdu = session.wrap(ins, p1, p2, data)
        try:
            response = self.send_raw_apdu(apdu)
        except BaseException:
            # The card may have run the command, so the session is out of step.
            session.close()
            raise
        return session.unwrap(response)
