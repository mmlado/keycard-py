# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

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

- `Transport(exclusive=True)` connects in exclusive mode, in which no other program can connect to the reader while the connection is open; a connect refused because another program holds the card raises `CardInUseError`, a `TransportError`
- `keycard.ident_applet.IdentApplet` reads a card's Identity Certificate with `select()` and stores one with `store(certificate, private_key)`, after checking that the two belong together; `create_identity(ca_private_key)` makes both
- `export_extended_public_key(keypath)` exports the public key at a path with its chain code; the path needs at least one component

### Changed

Each of these can break code written for 0.5.0.

- `status` gives whether a key is loaded as `has_master_key`, where it was `initialized`, which read as `is_initialized`
- `export_key` starts a path string where the string says, as `sign` does, so a bare index such as `0/1` starts at the current key; it exported from the master key. It raises `ValueError` when `source` names another start than the string, and on applet 4.0 and later for a path that does not start at the master key
- `set_pinless_path` raises `ValueError` for a path that does not start at the master key, where it dropped a leading `./` or `../`
- `verify_pin` raises `PINBlockedError` for a blocked PIN, where it raised `RuntimeError`, and `unblock_pin` raises `PUKBlockedError` when the PUK has no tries left; both are an `APDUError`
- `status`, `get_key_path` and `send_secure_apdu` raise `InvalidStateError` without an open secure channel, where they raised `RuntimeError`
- On a Secure Channel V2 card, the commands applet 4.x does not have raise `InvalidStateError` without sending: `derive_key`, `set_pinless_path`, `change_pairing_secret`, `get_key_path`, `sign_pinless`, `ident`, and `sign_with_path` or `export_key` with `make_current=True`, where they were sent and raised `APDUError`, or from `export_key` returned a key that was not made current
- `CardInterface` has `pin_tries_left` and `puk_tries_left`, and a secure channel has `close()`, so a card or channel object of your own needs them
- pyscard 2.0.8 or later is required

### Fixed

- A path component is the ASCII digits of a number below 2^31, with or without `'`; anything else raises `ValueError`. `m/2147483648'` was sent as `m/0'`, `m/4294967296` raised `OverflowError`, and digits of other scripts counted
- `init` raises `ValueError` for `pin_retries` above 6 on a Secure Channel V2 card, which applets 4.0 and 4.0.1 refuse with 6F00
- `load_key` raises `ValueError` for an argument that does not fit the key type, a private key or chain code that is not 32 bytes, and a public key that is not the private key's, where it dropped them and the card could hold a key that cannot derive
- On a Secure Channel V2 card before INIT, every command through the secure channel but `init` and `get_challenge` raises `InvalidStateError`, where the applet's empty success made `verify_pin` return `True`
- A failed `open_secure_channel()` sets `session` to `None`, where the old session still counted as open; on Secure Channel V1 an OPEN SECURE CHANNEL answer that is not 48 bytes raises `InvalidResponseError`, where it raised `ValueError`
- `sign` with `SCHNORR_BIP340` on an applet before 4.0 raises `InvalidStateError` without sending, where it could return an ECDSA signature by another key; a reply to a Schnorr request without a Schnorr signature raises `InvalidResponseError`
- `is_pin_verified` is `True` after `unblock_pin`, as the card leaves the new PIN verified, where it was `False`
- `ident()` goes through an open secure channel on applet 3.x, where it was sent in plain and broke the channel
- `pin_tries_left` and `puk_tries_left` hold the tries left after a wrong PIN or PUK
- `load_key` with `ECC` was refused about once in 256 calls, and about once in 65536 the card took the key for an extended one with a chain code nobody sent
- A transport error during a secured command closes the session, and `open_secure_channel()` starts a new one
- `sign()` raised `ValueError` for about one ECDSA signature in 512, whose S starts with a zero byte
- The jCardSim test run failed at random on applet 3.2

## [0.5.0] - 2026-12-05

### Added

- `ecdh` accepts a 33-byte compressed or 32-byte x-only peer key; `keycard.crypto.ecdh.uncompressed_public_key` converts it to the uncompressed point the card takes
- The hardware tests also run against the applet in jCardSim at 3.2, 4.0 and 4.0.1, with `python tools/simulator.py` and in CI; `KEYCARD_SIMULATOR=<host:port>` points them at a running simulator
- A hardware test for master key export and signing in LEE mode, fixed in applet 4.0.1

### Fixed

- `select()` failed on applet 4.0, whose SELECT answer declares the application info template one byte short

## [0.4.0] - 2026-10-11

### Added

- Python 3.10 and later are supported, tested up to 3.14
- Applet 4.x: Secure Channel V2, with the Identity Certificate checked against trusted Keycard CAs (`KeyCard(ca_public_keys=..., trusted_identity_keys=...)`, the official CA by default)
- The 4.x SELECT fields in `ApplicationInfo`: status, PIN retries, LEE mode and Identity Certificate
- `KeyCard.secure_channel_version`, chosen from the applet version
- Pairing Mode on applet 3.2
- NDEF data up to 512 bytes, stored in chunks (applet 3.2+) and read in segments (applet 4.0+)
- `init` takes PIN and PUK retry limits and an Alternate PIN
- `get_challenge(length)` returns random bytes from the card; applet 4.0 needs the secure channel, and earlier applets that have the command also answer without one
- Schnorr (BIP-340) signing on applet 4.0: `sign(..., algorithm=SigningAlgorithm.SCHNORR_BIP340, tweak=...)`, with a 32-byte tweak of zeros by default
- LEE on applet 4.0: `LoadKeyType.LEE_SEED` loads a seed in LEE mode, and `export_lee(path)` returns its ASK, NSK, VSK_D and VSK_Z keys
- `export_bip85(path, length)` on applet 4.0 returns 1 to 64 bytes of BIP-85 entropy
- `ecdh(public_key, path)` on applet 4.0 returns the raw shared secret with the key at a NIP-44 or EIP-1581 path
- Opt-in hardware tests (`KEYCARD_READER`, `KEYCARD_DESTRUCTIVE`) and `tools/load_test_identity.py`
- A `py.typed` marker, so type checkers use the package's annotations

### Changed

- TLV parsing and encoding use the `ber-tlv` package (`~=0.0.6`)
- AES, secp256k1 ECDH and ECDSA verification use the `cryptography` package; `pyaes` is no longer a dependency
- The secure channel is behind an interface in `keycard.secure_channel`; `SecureChannel` is now `SecureChannelV1`
- AES-CBC, CBC-MAC and the ISO 7816-4 padding moved into `keycard.secure_channel.v1`; `keycard.crypto.aes` and `keycard.crypto.padding` are removed
- `open_secure_channel()` takes no arguments: 3.x cards use the stored `pairing` and always run MUTUALLY AUTHENTICATE, and 4.x cards check the trusted Keycard CAs
- `pair()` stores and returns a `Pairing(slot, key)` named tuple; `unpair()` clears it
- `pair`, `unpair` and `mutually_authenticate` raise `InvalidStateError` on cards without Secure Channel V1
- `init()` takes the pairing secret as optional: required on 3.x, rejected on 4.x
- `commands.open_secure_channel` and `commands.init` handle both secure channel versions
- `ident()` returns the CA public key in compressed form
- `select()` and `factory_reset()` reset the secure channel and PIN state
- `sign()` signs with the master key on 4.x, which has no current key
- `load_key` accepts seeds of 16 to 64 bytes

### Fixed

- `ident()` recovered the CA key from the wrong digest
- `verify_pin` marked the PIN as verified when the card rejected it
- `SignatureResult.r` and `.s` dropped leading zero bytes; they are now always 32 bytes
- Secure Channel V1 failed to decrypt a 3.x card's rejection of an unknown instruction; it now raises `APDUError` with the card's status word

## [0.3.0] - 2025-08-24

### Changed

- `open_secure_channel` also runs MUTUALLY AUTHENTICATE, unless told not to
- The sign methods return a `SignatureResult`
- IDENT returns the public key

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
- GET DATA command
- STORE DATA command
- FACTORY RESET command

[unreleased]: https://github.com/mmlado/keycard-py/compare/v0.7.0...HEAD
[0.7.0]: https://github.com/mmlado/keycard-py/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/mmlado/keycard-py/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/mmlado/keycard-py/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/mmlado/keycard-py/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/mmlado/keycard-py/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/mmlado/keycard-py/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/mmlado/keycard-py/releases/tag/v0.1.0
