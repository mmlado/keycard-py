# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.8.0] - 2026-12-15

### Added

- `keycard.parsing.metadata.Metadata` reads and writes the card's name and wallet numbers, which clients keep in the PUBLIC data slot: `Metadata.parse(card.get_data())` and `card.store_data(metadata.to_bytes())`
- `KeyCard.unpair_others()` frees every persistent pairing slot of a 3.x card but the one of `KeyCard.pairing`, however many slots the applet has
- `KeyCard.select(instance=n)` selects the applet instance with that index, 1 to 255. Selecting another instance than the last `select` did sets `KeyCard.pairing` to `None`, since each instance has its own pairings
- `Transport(reader=...)` takes the index or the name of the PC/SC reader to connect to, also for `with KeyCard(transport)`. The start of a name is enough when only one reader has it
- `keycard.transport.reader_names()` returns the names of the PC/SC readers

### Changed

- `Transport.connect` takes the name of a reader as well as its index, so its argument is now called `reader`, where it was `index`: `connect(index=1)` becomes `connect(1)`

### Fixed

- `init` took 0 for `pin_retries` or `puk_retries` as the default; it now raises `ValueError`, as for any other value out of range
- After a `select` that failed, `KeyCard` kept its session as open although the card may have closed its channel or moved out of step with it. The session now ends, and `CardState.is_secure_channel_lost` says whether the card may still hold the channel

## [0.7.0] - 2026-12-15

### Added

- `KeyCard.state` gives a `CardState`, which holds what is known of the card: its SELECT answer, the session, the pairing, whether it is initialized, whether the PIN is verified and the tries left. `KeyCard`'s properties read it
- `KeyCard.is_lee_mode` and `CardState.is_lee_mode`: SELECT reports LEE mode, `load_key` with `LoadKeyType.LEE_SEED` turns it on, and another key type, `generate_key`, `remove_key` and `factory_reset` turn it off
- `CardState.is_secure_channel_lost` says whether the card may hold a secure channel that has no session here, as after a transport error, a secured reply that does not verify, or an `open_secure_channel` that failed after sending. `select()`, `factory_reset()`, an open the card refuses and a plain 6982 answer to a secured command end it
- `WrongPINError` and `WrongPUKError`, both `APDUError`s, whose `tries_left` says how many tries the card still allows; `PINBlockedError` and `PUKBlockedError` derive from them, with `tries_left` 0
- `SecureChannelNotOpenError`, `PINNotVerifiedError` and `UnsupportedByAppletError`, each an `InvalidStateError`, for a command that needs an open secure channel, a verified PIN or another applet version
- `keycard.transport.CardTransport`, a `typing.Protocol` for what `KeyCard` and `IdentApplet` need of a transport: `connect`, `disconnect` and `send_apdu`
- `SecureChannelV1.open(transport, pairing, card_public_key)` and `SecureChannelV2.open(transport, identity_certificate, ca_public_keys, trusted_identity_keys)` run the handshake over a `CardTransport` and return the open channel
- Helpers for commands and replies: `keycard.apdu.command` and `keycard.apdu.response_data`; `keycard.parsing.tlv.Template`, which names the missing tag or template in its `InvalidResponseError`; `keycard.parsing.keypath.parse`, which turns 4-byte path components into a path string; `ApplicationStatus.parse`, `ExportedKey.parse`, `LeeKeys.parse` and `SignatureResult.parse`; and `KeyPath`'s `from_master`, which refuses a path that does not start at m, and `allow_empty`, which reads `''` as the master key

### Changed

Each of these can break code written for 0.6.0.

- `KeyCard.status` returns an `ApplicationStatus`, so `status['pin_retry_count']` becomes `status.pin_retry_count`
- `KeyCard.get_key_path` returns the current key's path as a string such as `"m/44'/60'/0'/0/0"`, and `"m"` for the master key or when no key is loaded, where it returned a list of ints
- `SignatureResult` is a plain dataclass: `SignatureResult(algo, r, s, public_key, recovery_id)` takes `r` and `s` as 32 bytes each, where it took the digest and `r` and `s` as ints and recovered the public key itself
- Response data is `bytes`: `Transport.send_apdu` and `KeyCard.send_raw_apdu` return it, and a transport of your own must, since a list of ints now fails
- `KeyCard` and `IdentApplet` take any `CardTransport`, and create a `Transport()` only when given `None`
- `KeyCard.session`, `card_public_key`, `pin_tries_left` and `puk_tries_left` are read-only; `pairing` can still be set
- `pair` takes the pairing secret as `pairing_secret`, as `init` does, where the parameter was `shared_secret`
- `SecureChannelV1` is no longer a dataclass. `SecureChannelV1(enc_key, mac_key, iv)` builds an open channel, where it built a closed one unless `authenticated=True` was passed. Its keys, IV, `authenticated` and `previous_iv` are no longer public, `wrap_apdu` and `unwrap_response` are removed (`wrap` and `unwrap` do their work), and `repr()` no longer shows the session keys. `wrap` and `unwrap` on a closed channel raise `InvalidStateError`, as `SecureChannelV2.wrap` does, where they raised `ValueError`
- Before sending, a command raises the `InvalidStateError` subclass for the need it misses: `NotSelectedError`, `NotInitializedError`, `SecureChannelNotOpenError`, `PINNotVerifiedError` or `UnsupportedByAppletError`, the last for a Secure Channel V1 command or option on a V2 card, and for a Schnorr signature, `export_lee`, `export_bip85` or `ecdh` before applet 4.0. A command that needs the secure channel checks it first, after only the Secure Channel V1 check, and on a 4.x card INIT next, before the PIN, its arguments or the applet version, so a call can raise another error than in 0.6.0. `send_secure_apdu` raises `SecureChannelNotOpenError` without an open channel. While the secure channel is lost, `pair`, and `get_data`, `get_challenge`, `sign_pinless` and `ident` where they would send in plain, raise `InvalidStateError` itself, as does opening Secure Channel V1 without a pairing; a command that needs the secure channel raises `SecureChannelNotOpenError` then. `get_challenge` checks its length first and does not need INIT
- `NotSelectedError` and `NotInitializedError` are now `InvalidStateError`s
- `generate_key` needs a verified PIN
- `export_lee`, `export_bip85` and `ecdh` raise `UnsupportedByAppletError` before sending to an applet before 4.0, where the card's refusal raised `APDUError`
- `unblock_pin` raises `WrongPUKError` for a wrong PUK, still an `APDUError`
- A PIN, PUK or Alternate PIN is a string of ASCII digits, 6 for a PIN and 12 for a PUK, checked before sending by `init`, `verify_pin`, `change_pin`, `change_puk` and `unblock_pin`. Bytes raise `TypeError`, and anything else `ValueError: PIN must be 6 digits`, `PUK must be 12 digits` or `Alternate PIN must be 6 digits`. `init` on 4.x checks before opening the secure channel, `unblock_pin` checks the PUK and the PIN apart, and `verify_pin` keeps a previous verification when it refuses a PIN this way. Before, the card refused some of these with 6A80; `init` could split PIN and PUK wrongly (PIN `12345` with PUK `1234567890123` set the PIN 123451) and stored an Alternate PIN that was not all digits; and `unblock_pin` sent an 11-digit PUK, which counted as a wrong PUK
- A pairing secret given as bytes must be 32 bytes in `init`, `pair` and `change_pairing_secret`, or they raise `ValueError('Pairing secret must be 32 bytes')` before sending. `init` sent any length, and applet 3.x, which reads the INIT data at fixed offsets, took a longer secret's extra bytes as the retry limits and the Alternate PIN, took those as part of a shorter secret, or refused the data with 6A80
- Key paths are strings only. `KeyPath` loses its `source` parameter, and it and every method that takes a path raise `TypeError` for bytes before sending, and `sign_with_path` and `set_pinless_path` raise it for `None` too; `set_pinless_path('')` still clears the PIN-less path
- A path that has to start at m raises `ValueError: Path '<path>' must start at m`: in `export_lee`, `export_bip85`, `ecdh` and `set_pinless_path`, and on applet 4.0 and later in `export_key`, `export_extended_public_key`, which also refuses `'.'` and `'..'`, and `sign_with_path`, which the card refused with 6B00
- Error messages changed: 'User PIN must be exactly 6 digits.' and 'PUK must be exactly 12 digits.' are 'PIN must be 6 digits' and 'PUK must be 12 digits'; 'alt_pin must be 6 digits' is 'Alternate PIN must be 6 digits'; 'Shared secret must be 32 bytes' and 'Pairing secret must be 32 bytes.' are 'Pairing secret must be 32 bytes'; 'Derivation path cannot be empty' is 'Empty path'; 'Too many components in derivation path' is 'Too many components in key path', in every method that takes a path; on applet 4.0 and later, `export_extended_public_key('.')` and `('..')` give "Path '.' must start at m" where they gave 'An extended public key needs a path of at least one component'; and `select`'s 'Invalid top-level tag, expected 0xA4' is 'No template 0xA4 in reply'
- Command data of more than 255 bytes raises `ValueError` with its length, where it raised `bytes must be in range(0, 256)`. Through Secure Channel V1, more than 223 bytes of data raises `ValueError` with the length and the maximum, as V2 already did past its own limit of 242
- A malformed reply raises `InvalidResponseError`, where `ValueError`, `IndexError` or `RuntimeError` escaped: from `select` (an empty reply or a lone 0x80), `status`, `get_key_path`, `generate_mnemonic`, `sign` (also a signature that gives no public key and a Schnorr signature for another algorithm), the exports without their 0xA1 template, and the Secure Channel V2 handshake (a card key that is not a point, checked after the card's signature). Some replies that were accepted raise it too: an export without a key it guarantees, or with a key of the wrong length, where the export returned what the reply held, and a SELECT with a Secure Channel V1 public key that is not a secp256k1 point, which `select` kept and `open_secure_channel` or `init` later failed on with `ValueError`
- A Secure Channel V1 reply that is too short, fails its MAC, is not a whole number of 16-byte blocks, or has invalid padding or no status word raises `InvalidResponseError` and closes the channel, as on V2, where `ValueError` escaped and the channel stayed open. Padding is checked as ISO/IEC 9797-1 method 2, as the applet checks it, and `keycard.secure_channel.v1.cbc_decrypt` raises `ValueError` when anything but zeros, or a block or more of zeros, follows the last 0x80

### Removed

- `keycard.commands`, `keycard.preconditions` and `CardInterface`: `KeyCard` is the interface to the card, with a method for each command function of the same name, except `change_secret` (`change_pin`, `change_puk`, `change_pairing_secret`), `get_status` (`status`, `get_key_path`), `sign` (`sign`, `sign_with_path`, `sign_pinless`) and `export_key` (`export_key`, `export_current_key`)
- `mutually_authenticate`: opening Secure Channel V1 runs the only MUTUALLY AUTHENTICATE the card accepts, and it refuses a second with 6985
- `export_key`'s `source` argument: a path string says where it starts
- `KeyCard.is_session_open`: use `is_secure_channel_open`
- `keycard.apdu.encode_lv`: use `keycard.apdu.command`
- `Capabilities.parse`: use `Capabilities(value)`
- `keycard.parsing.tlv.parse_tlv`: use `Template`

### Fixed

- While the card may hold a secure channel that has no session here, `pair`, `get_data`, `get_challenge`, `sign_pinless` and `ident` raise `InvalidStateError` without sending, and `pair` does too while a session is open. Before, `get_data` returned the card's encrypted reply as the data, `get_challenge` on applet 3.x failed or returned that reply, `ident` was refused with 6982, and `pair` raised `InvalidResponseError` and could leave an open channel out of step, so the next secured command failed with 6F05
- On Secure Channel V1, a plain 6982 answer to a secured command, as applet 3.x sends after closing its channel on a bad MAC, closes the session, as on V2, and leaves no secure channel lost, so the plain commands still go out. Before, the session stayed open and the commands sent through it after that failed, most with 6985. The command still raises `APDUError` with 6982
- `verify_pin` and `unblock_pin` cleared `is_pin_verified` on a plain 6982 answer, and `verify_pin` when it raised before sending, although the card kept the PIN verified; they now leave it as it was
- `sign_pinless` sends SIGN in plain when no secure channel is open, as applet 3.x allows, where it raised `InvalidStateError`
- `sign` reads a raw signature reply (tag 0x80: r, s and recovery ID) and gives the public key it recovers, where it raised `ValueError`
- `store_data` and `get_data` take the slot as the int 0, 1 or 2 too, as the applets do, and raise `ValueError` before sending for any other value, where they raised `AttributeError`
- `factory_reset` clears `pairing`, as the card drops every pairing
- `derive_key` requires its `path`, where a call without one raised `ValueError`; `'m'` makes the master key current
- `pair` is typed to take the pairing secret as `str | bytes`, as it accepts

## [0.6.0] - 2026-12-06

### Added

- `Transport(exclusive=True)` connects in exclusive mode, in which no other program can connect to the reader while the connection is open; shared mode stays the default. A connect that another program's hold on the card refuses raises `CardInUseError`, a `TransportError`
- `keycard.ident_applet.IdentApplet` talks to the Ident applet, which gives a card its Identity Certificate: `select()` returns the certificate or `None`, and `store(certificate, private_key)` stores one with the private key of its Identity Key, after checking that the two belong together. `create_identity(ca_private_key)` makes both. `tools/load_test_identity.py` and the simulator tests use them
- `export_extended_public_key(keypath)` exports the public key at a path with its chain code. It raises `ValueError` for a path without a component, since no applet gives a usable extended public key for the master key

### Changed

Each of these can break code written for 0.5.0.

- `status` gave whether a key is loaded under the name `initialized`, which reads as `is_initialized`, whether the card has a PIN; the field is now `has_master_key`, and `initialized` is gone
- `export_key` dropped the `./` or `../` of a path string and exported from the master key; it now sends where the string starts, as `sign` does, so a bare index such as `0/1` starts at the current key. It raises `ValueError` when `source` names another start than the string, and on applet 4.0 and later for a path that does not start at the master key
- `set_pinless_path` dropped the `./` or `../` of a path too; it now raises `ValueError` for a path that does not start at the master key
- A blocked PIN raised `RuntimeError`, which is not a `KeyCardError`; `verify_pin` now raises `PINBlockedError`, and `unblock_pin` raises `PUKBlockedError` when the PUK has no tries left. Both are an `APDUError`
- `status`, `get_key_path` and `send_secure_apdu` raised `RuntimeError` without an open secure channel; they now raise `InvalidStateError`, as the commands do
- `derive_key`, `set_pinless_path`, `change_pairing_secret`, `get_key_path`, `sign_pinless`, and `sign_with_path` or `export_key` with `make_current=True` were sent to a Secure Channel V2 card, whose applet has none of them, and came back as `APDUError`, or from `export_key` as a key that was not made current; they now raise `InvalidStateError` without sending, as `pair` does
- `ident()` raises `InvalidStateError` on applet 4.0 and later, which has no such command, without sending
- `CardInterface` has `pin_tries_left` and `puk_tries_left`, and a secure channel has `close()`, so a card or channel object of your own needs them
- pyscard 2.0.8 or later is required: `Transport` names the disposition itself, a power-down as before

### Fixed

- A path string took any number as a component: `m/2147483648'` gave the bytes of `m/0'`, `m/4294967296` raised `OverflowError`, and digits of other scripts counted. A component is now the ASCII digits of a number below 2^31, with or without `'`, and anything else raises `ValueError`; `m/2147483648`, which the card derived as `m/0'`, is refused too
- `init` took `pin_retries` of 7 to 10 on a Secure Channel V2 card, which applets 4.0 and 4.0.1 answer with 6F00; it now raises `ValueError` above 6 there
- `load_key` dropped arguments that did not fit the key type, and the card then held a key that could not derive: a chain code with `ECC`, no chain code with `EXTENDED_ECC`, a seed with either, a key with `BIP39_SEED` or `LEE_SEED`. Each now raises `ValueError`, as do a private key or chain code that is not 32 bytes and a public key that is not the private key's
- On a Secure Channel V2 card before INIT, `verify_pin` returned `True` and other commands an empty answer, because the applet answers there with an empty success; every command through the secure channel but `init` and `get_challenge` now raises `InvalidStateError`
- When `open_secure_channel()` failed on a card that had a session, the old session still counted as open, although the card had dropped it; `session` is now `None` whenever it raises. On Secure Channel V1 an OPEN SECURE CHANNEL answer that is not 48 bytes raises `InvalidResponseError`, where it raised `ValueError` from the cipher
- `sign` with `SCHNORR_BIP340` on an applet before 4.0 could return an ECDSA signature by another key, labelled Schnorr; it now raises `InvalidStateError` without sending, and an answer to a Schnorr request with no Schnorr signature raises `InvalidResponseError`
- `is_pin_verified` was `False` after `unblock_pin`, although the card leaves the new PIN verified
- `ident()` sent IDENTIFY CARD in clear while a secure channel was open, which broke the channel; it now goes through the channel on an applet before 4.0
- The tries left after a wrong PIN or PUK were dropped; they are now in `pin_tries_left` and `puk_tries_left`, without another command
- `load_key` with `ECC` was refused about once in 256 calls, with 6A80 or 6F00, and about once in 65536 the card took the key for an extended one with a chain code nobody sent: the applet looks for a chain code right after the private key, where it found a byte of the encrypted command. The command now ends with a byte of its own
- A transport error during a secured command left the secure channel open with state the card no longer shared; the session now closes, and `open_secure_channel()` starts a new one
- `sign()` raised `ValueError` for about one ECDSA signature in 512, where the card sends an S that starts with a zero byte
- The jCardSim run failed at random on applet 3.2, where INIT generates the secure channel key again and jCardSim misread a key of a different length

## [0.5.0] - 2026-12-05

### Added

- Hardware test for master key export and signing in LEE mode, fixed in applet 4.0.1
- `ecdh` accepts a 33-byte compressed or 32-byte x-only peer key, lifted to the uncompressed point the card takes; `keycard.crypto.ecdh.uncompressed_public_key` does the conversion
- The hardware tests also run against the applet in jCardSim at 3.2, 4.0 and 4.0.1, with `python tools/simulator.py` and in CI; `KEYCARD_SIMULATOR=<host:port>` points them at a running simulator

### Fixed

- `select()` failed on the applet tagged 4.0, whose SELECT answer declares the application info template one byte short

## [0.4.0] - 2026-10-11

### Added

- Python 3.10 and later are supported and tested, up to 3.14
- Support Pairing Mode for Keycard version 3.2
- Store NDEF data up to 512 bytes in chunks (applet 3.2+) and read it in segments (applet 4.0+)
- `KeyCard.secure_channel_version`, chosen from the applet version
- Applet 4.x support: Secure Channel V2 with Identity Certificate verification against trusted Keycard CAs (`KeyCard(ca_public_keys=..., trusted_identity_keys=...)`, official CA by default)
- 4.x SELECT fields in `ApplicationInfo`: status, PIN retries, LEE mode and Identity Certificate
- `init` accepts PIN/PUK retry limits and an Alternate PIN
- Opt-in hardware tests (`KEYCARD_READER`, `KEYCARD_DESTRUCTIVE`) and `tools/load_test_identity.py`
- GET CHALLENGE: `get_challenge(length)` returns random bytes from the card; applet 4.0 requires the secure channel, earlier applets with the command also answer without one
- Schnorr (BIP-340) signing on applet 4.0: `sign(..., algorithm=SigningAlgorithm.SCHNORR_BIP340, tweak=...)`; the 32-byte tweak defaults to zeros
- LEE on applet 4.0: `LoadKeyType.LEE_SEED` loads a seed in LEE mode and `export_lee(path)` returns its ASK, NSK, VSK_D and VSK_Z keys
- EXPORT BIP85 on applet 4.0: `export_bip85(path, length)` returns 1 to 64 bytes of BIP-85 entropy
- ECDH on applet 4.0: `ecdh(public_key, path)` returns the raw shared secret with the key at a NIP-44 or EIP-1581 path
- The package ships a `py.typed` marker, so type checkers use its annotations

### Changed

- TLV parsing and encoding use the `ber-tlv` package
- AES, secp256k1 ECDH and ECDSA verification use the `cryptography` package; `pyaes` is no longer a dependency
- The secure channel is behind an interface in `keycard.secure_channel`; `SecureChannel` is now `SecureChannelV1`
- `pair`, `unpair` and `mutually_authenticate` raise `InvalidStateError` on cards that don't use Secure Channel V1
- `open_secure_channel()` takes no arguments: 3.x cards use the stored `pairing` and always run MUTUALLY AUTHENTICATE; 4.x cards check the trusted Keycard CAs
- `pair()` stores and returns a `Pairing(slot, key)` named tuple; `unpair()` clears it
- `init()` takes the pairing secret as optional: required on 3.x, rejected on 4.x
- `commands.open_secure_channel` and `commands.init` handle both secure channel versions
- AES-CBC, CBC-MAC and the ISO 7816-4 padding moved into `keycard.secure_channel.v1`; `keycard.crypto.aes` and `keycard.crypto.padding` are removed
- `ident()` returns the CA public key in compressed form
- `select()` and `factory_reset()` reset the secure channel and PIN state
- `sign()` signs with the master key on 4.x, which has no current key
- `load_key` accepts seeds of 16 to 64 bytes
- The `ber-tlv` dependency accepts patch releases (`~=0.0.6`)

### Fixed

- `ident()` recovered the CA key from the wrong digest
- `verify_pin` marked the PIN as verified when the card rejected it
- `SignatureResult.r` and `.s` dropped leading zero bytes; they are now always 32 bytes
- Secure Channel V1 failed to decrypt a 3.x card's rejection of an unknown instruction; it now raises `APDUError` with the card's status word

## [0.3.0] - 2025-08-24

### Changed

- Open Secure Channel also mutually authenticates unless specified otherwise.
- SignatureResult object returned by sign methods
- Identity returns public key.

## [0.2.0] - 2025-08-06

### Added

- LOAD KEY command
- SET PINLESS PATH command
- GENERATE MNEMONIC command
- DERIVE KEY command

## [0.1.0] - 2025-08-05

### Added

- INIT command
- IDENT command
- OPEN SECURE CHANNEL command
- MUTUALLY AUTHENTICATE command
- PAIR command
- UNPAIR command
- GET STATUS command
- VERIFY PIN command
- CHANGE PIN command
- UNBLOCK PIN command
- REMOVE KEY command
- GENERATE KEY command
- SIGN command
- EXPORT KEY command
- GET_DATA command
- STORE DATA command
- FACTORY RESET command


[unreleased]: https://github.com/mmlado/keycard-py/compare/v0.8.0...HEAD
[0.8.0]: https://github.com/mmlado/keycard-py/compare/v0.7.0...v0.8.0
[0.7.0]: https://github.com/mmlado/keycard-py/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/mmlado/keycard-py/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/mmlado/keycard-py/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/mmlado/keycard-py/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/mmlado/keycard-py/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/mmlado/keycard-py/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/mmlado/keycard-py/releases/tag/v0.1.0
