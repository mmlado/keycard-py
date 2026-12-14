# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- `WrongPINError` and `WrongPUKError` for a wrong PIN or PUK: both are an `APDUError`, and `tries_left` says how many tries the card still allows. `PINBlockedError` and `PUKBlockedError` derive from them, with `tries_left` 0
- `CardState` holds what is known of a card: its answer to SELECT, the session, the Pairing, whether it is initialized, whether the PIN is verified, and the tries left. `KeyCard.state` gives it, and the properties of `KeyCard` read it
- `CardState.is_secure_channel_lost` says whether the card may hold a secure channel that has no open session here, as after a transport error: a channel opened, or `open_secure_channel` failed after sending, since the last `select()`, `factory_reset()`, open the card refused or plain 6982 answer to a secured command, and no session is open now
- `KeyCard.is_lee_mode` says whether the card is in LEE mode: SELECT reports it, `load_key` with `LoadKeyType.LEE_SEED` turns it on, and another key type, `generate_key`, `remove_key` and `factory_reset` turn it off. `CardState` has it as `is_lee_mode`
- `SecureChannelNotOpenError`, `PINNotVerifiedError` and `UnsupportedByAppletError`, each an `InvalidStateError`: the first is raised when a command needs an open secure channel, the second when it needs a verified PIN, the third for a Secure Channel V1 command or option on a Secure Channel V2 card and for a Schnorr signature, `export_lee`, `export_bip85` or `ecdh` before applet 4.0
- `keycard.transport.CardTransport`, a `typing.Protocol` for what `KeyCard` and `IdentApplet` need of a transport: `connect`, `disconnect` and `send_apdu`
- `keycard.apdu.command` builds a command APDU and `keycard.apdu.response_data` gives the data of a response, raising `APDUError` for a status word other than 0x9000
- `keycard.parsing.tlv.Template` reads the tags of a reply and of the templates inside it; a missing template, a missing tag or a value of the wrong length raises `InvalidResponseError` naming the tag and where it was looked for
- `KeyPath` takes `from_master`, which refuses a path that does not start at m, and `allow_empty`, which reads the empty string as the master key
- `keycard.parsing.keypath.parse` reads a key path that a reply gives as 4-byte components, such as GET STATUS for the current key, and returns it as a string from m
- `SecureChannelV1.open(transport, pairing, card_public_key)` and `SecureChannelV2.open(transport, identity_certificate, ca_public_keys, trusted_identity_keys)` run the handshake over a `CardTransport` and return the open channel: on V1 OPEN SECURE CHANNEL and MUTUALLY AUTHENTICATE, on V2 the Identity Certificate check before anything is sent, then OPEN SECURE CHANNEL and the card's signature. `KeyCard.open_secure_channel` checks the card's state and calls them

### Changed

Each of these can break code written for 0.6.0.

- `keycard.commands`, `keycard.preconditions` and `CardInterface` are removed; `KeyCard` is the interface to the card. Each command function has a `KeyCard` method of the same name, except `change_secret` (`change_pin`, `change_puk`, `change_pairing_secret`), `get_status` (`status`, `get_key_path`), `sign` (`sign`, `sign_with_path`, `sign_pinless`) and `export_key` (`export_key`, `export_current_key`); `mutually_authenticate` is removed and has no `KeyCard` method
- `KeyCard` and `IdentApplet` accept any `CardTransport`, and fall back to `Transport()` only when the argument is `None`; an object that is falsy but is a transport is no longer replaced
- `Transport.send_apdu`, and so `KeyCard.send_raw_apdu`, return the response data as `bytes`, not a list of ints
- A command with more than 255 bytes of data raises `ValueError` with its length, where it raised `ValueError: bytes must be in range(0, 256)`
- `KeyCard`, `IdentApplet` and the secure channels no longer convert `APDUResponse.data` with `bytes(...)`: a transport of your own must return the response data as `bytes`; a list of ints, as `Transport` returned in 0.6.0, now fails
- `keycard.apdu.encode_lv` is removed; `keycard.apdu.command` builds a command with its Lc
- `KeyCard.unblock_pin` raised a plain `APDUError` for a wrong PUK; it now raises `WrongPUKError`, which is still an `APDUError`
- `KeyCard.session`, `card_public_key`, `pin_tries_left` and `puk_tries_left` can no longer be assigned; `pairing` still can
- `KeyCard.is_session_open` is removed; `is_secure_channel_open` tells whether the secure channel is open
- `generate_key` needs a verified PIN and raises `PINNotVerifiedError` before sending without one
- `NotSelectedError` and `NotInitializedError` are now `InvalidStateError`s, so `except InvalidStateError` catches them
- A need a command checks before sending raises the subclass of `InvalidStateError` for its rule: `NotSelectedError`, `NotInitializedError`, `SecureChannelNotOpenError`, `PINNotVerifiedError` or `UnsupportedByAppletError`; `KeyCard.send_secure_apdu` raises `SecureChannelNotOpenError` without an open channel. Opening a Secure Channel V1 channel without a Pairing still raises `InvalidStateError` itself, as do `pair` while the card may hold a secure channel and `get_data`, `get_challenge`, `sign_pinless` and `ident` when they would send in plain while the secure channel is lost
- `SignatureResult` is a plain dataclass whose constructor takes `algo`, `r` and `s` as 32 bytes each, `public_key` and `recovery_id`, where it took the digest and `r` and `s` as ints and recovered the key itself; `SignatureResult.parse` reads a SIGN reply
- `sign` raises `InvalidResponseError` for a malformed reply, a signature that gives no public key or recovery ID, or a Schnorr signature for another algorithm, where it raised `ValueError`, `IndexError` or `RuntimeError`
- `export_key` and `export_extended_public_key` raise `InvalidResponseError` for a reply without its 0xA1 template, where they raised `ValueError`; `ExportedKey.parse`, given the `KeyExportOption` asked for, and `LeeKeys.parse` read the EXPORT KEY and EXPORT LEE replies
- `export_key`, `export_current_key` and `export_extended_public_key` raise `InvalidResponseError` for a reply without the keys the export guarantees, at their lengths: the 65-byte public key for a public export, with the 32-byte chain code for `export_extended_public_key`, and the 32-byte private key for a private export, which comes without its public key; they returned what the reply held. A public key that is not 65 bytes, or a private key or chain code that is not 32, raises it too, also where the export does not guarantee it
- `KeyCard.status` returns an `ApplicationStatus` with `pin_retry_count`, `puk_retry_count` and `has_master_key` in place of a dict, so `status['pin_retry_count']` becomes `status.pin_retry_count`; a malformed status reply raises `InvalidResponseError`, where it raised `ValueError` or `IndexError`
- `generate_mnemonic` raises `InvalidResponseError` for a reply of odd length, where it raised `ValueError`
- `unpair`, `change_pin`, `change_puk`, `change_pairing_secret`, `remove_key`, `derive_key`, `set_pinless_path`, `export_lee`, `export_bip85`, `ecdh`, `load_key`, `export_key`, `export_current_key`, `export_extended_public_key`, `sign`, `sign_with_path` and `store_data` check for an open secure channel before the PIN, their arguments or sending, and raise `SecureChannelNotOpenError` without one, where they raised `PINNotVerifiedError`, an argument error, `UnsupportedByAppletError` for a Schnorr signature before applet 4.0, or `SecureChannelNotOpenError` from `send_secure_apdu`
- On a 4.x card that is not initialized, with the channel open, `change_pin`, `change_puk`, `remove_key`, `export_lee`, `export_bip85`, `ecdh`, `load_key`, `export_key`, `export_current_key`, `export_extended_public_key`, `sign`, `sign_with_path` and `store_data` raise `NotInitializedError` before the PIN check, and `sign` and `sign_with_path` before their argument checks too, where they raised `PINNotVerifiedError` or an argument error
- `export_lee`, `export_bip85` and `ecdh` raise `UnsupportedByAppletError` before sending to an applet before 4.0, where the card's refusal raised `APDUError`
- `KeyPath` parses strings only, raising `TypeError` for anything else, so every method that takes a key path takes it as a string: `export_key`, `export_extended_public_key`, `derive_key`, `set_pinless_path`, `export_lee`, `export_bip85`, `ecdh` and `sign_with_path` raise `TypeError` before sending for a byte path, where they sent it, and `export_key`'s `source` argument is removed
- A path that does not start at m raises `ValueError: Path '<path>' must start at m` in `export_lee`, `export_bip85`, `ecdh`, `set_pinless_path` and, on applet 4.0 and later, `export_key` and `export_extended_public_key`, where each had its own message; on applet 4.0 and later `export_extended_public_key('.')` and `export_extended_public_key('..')` raise it too, where the message was 'An extended public key needs a path of at least one component'; `sign_with_path` raises `ValueError('Empty path')` for an empty path, where the message was 'Derivation path cannot be empty', and `TypeError` for `None` or another empty value that is not a string, where it raised `ValueError`; `set_pinless_path` raises `TypeError` for `None` or another empty value that is not a string, where it cleared the PIN-less path as `''` still does
- On applet 4.0 and later `sign_with_path` raises `ValueError` before sending for a path that does not start at m, where the card refused it with 6B00 and `APDUError` was raised
- `verify_pin` raises `ValueError: PIN must be 6 digits` before sending for a PIN that is not 6 ASCII digits, where the card answered 6A80 and `APDUError` was raised; a previous verification stays
- `change_pin` and `change_puk` check that the new PIN is 6 ASCII digits and the new PUK 12, raising `ValueError: PIN must be 6 digits` or `ValueError: PUK must be 12 digits` before sending, where the card answered 6A80 for one that was not all digits and the messages were 'User PIN must be exactly 6 digits.' and 'PUK must be exactly 12 digits.'
- `unblock_pin` checks the PUK and the new PIN separately, raising `ValueError: PUK must be 12 digits` or `ValueError: PIN must be 6 digits`, where it checked only that the two were 18 digits together: an 11-digit PUK with a 7-digit PIN was sent and, with the PIN blocked, counted by the card as a wrong PUK
- `verify_pin`, `change_pin`, `change_puk` and `unblock_pin` take a PIN or PUK as a string only and raise `TypeError` for bytes, where `verify_pin` raised `AttributeError` and the others accepted it
- `init` raises `ValueError` before sending, and on 4.x before opening the secure channel, for a PIN that is not 6 ASCII digits, a PUK that is not 12 or an Alternate PIN that is not 6. Before, a wrong split between PIN and PUK was accepted (PIN '12345' with PUK '1234567890123' left the card with the PIN 123451), other PIN and PUK formats were refused by the card with 6A80, and an Alternate PIN of 6 characters that were not all digits was stored by the card. The Alternate PIN message is 'Alternate PIN must be 6 digits', where it was 'alt_pin must be 6 digits', and a PIN, PUK or Alternate PIN given as bytes raises `TypeError`, where it was accepted
- `get_key_path` returns the key path of the current key as a string in the form the path arguments take, such as `"m/44'/60'/0'/0/0"`, or `"m"` for the master key and when no key is loaded, where it returned a list of ints; a reply that is not a whole number of 4-byte components raises `InvalidResponseError`
- A key path of more than 10 components raises `ValueError: Too many components in key path`, where the message was 'Too many components in derivation path'
- `KeyCard.mutually_authenticate()` is removed: opening a Secure Channel V1 runs the only MUTUALLY AUTHENTICATE the card accepts, and the card refuses a second one with 6985, so the method could not succeed
- `SecureChannelV1` is no longer a dataclass: `SecureChannelV1(enc_key, mac_key, iv)` builds an open channel, where it built a closed one unless `authenticated=True` was passed. `enc_key`, `mac_key`, `iv`, `authenticated`, `previous_iv`, `wrap_apdu` and `unwrap_response` are no longer public, and the channel has no dataclass `__eq__` and `__repr__`, so `repr()` no longer shows the session keys
- `SecureChannelV1.wrap` and `unwrap` on a closed channel raise `InvalidStateError('Secure channel is closed')`, as `SecureChannelV2.wrap` does, where they raised `ValueError('Secure channel not authenticated')`; `unwrap` still raises `APDUError` first for a failure status word
- A Secure Channel V1 reply whose MAC verifies but whose decrypted data has no valid padding, as when the IVs are out of step, raises `InvalidResponseError` and closes the channel, where `ValueError('Invalid ISO7816 padding')` escaped and the channel stayed open. The padding is checked as ISO/IEC 9797-1 method 2, as the applet checks it: `keycard.secure_channel.v1.cbc_decrypt` raises `ValueError` when anything but zeros follows the last 0x80, or a block or more of zeros does, where it dropped whatever followed the last 0x80
- A Secure Channel V1 reply whose encrypted data is not a whole number of 16-byte blocks raises `InvalidResponseError` and closes the channel, where `ValueError` escaped from the MAC check and the channel stayed open
- `SecureChannelV1.wrap` checks the length before it encrypts: more than 223 bytes of data raises `ValueError` with the length and the maximum, as `SecureChannelV2.wrap` does, where it raised `ValueError('bytes must be in range(0, 256)')`
- `KeyCard.select` and `ApplicationInfo.parse` raise `InvalidResponseError` when the SELECT reply holds a Secure Channel V1 public key that is not a valid secp256k1 point, where the key was kept and `open_secure_channel` and `init` raised `ValueError` when they used it. A reply with no key, or an empty one, is accepted as before
- `KeyCard.open_secure_channel` on a Secure Channel V2 card, and `SecureChannelV2.open`, raise `InvalidResponseError` when the card's public key in the OPEN SECURE CHANNEL reply is not a valid point, where `ValueError` escaped. The card's signature is still checked first
- `ident` raises `InvalidStateError` without sending while the secure channel is lost, where it sent IDENTIFY CARD in plain and applet 3.x refused it once with 6982
- `pair` and `change_pairing_secret` raise `ValueError('Pairing secret must be 32 bytes')` for a pairing secret given as bytes that is not 32 long, where the messages were 'Shared secret must be 32 bytes' and 'Pairing secret must be 32 bytes.'
- `pair` takes the pairing secret as `pairing_secret`, as `init` does, where the parameter was `shared_secret`
- `Capabilities.parse` is removed; `Capabilities(value)` gives the same flags
- `keycard.parsing.tlv.parse_tlv` is no longer public; `Template` reads the tags of a reply and of the templates inside it
- `KeyCard.select` and `ApplicationInfo.parse` raise `InvalidResponseError('No template 0xA4 in reply')` for a SELECT reply that neither starts with the 0x80 public key nor holds the 0xA4 template, where the message was 'Invalid top-level tag, expected 0xA4'

### Fixed

- `KeyCard.derive_key` raised `ValueError('Empty path')` when called without a path; `path` is now required, and `'m'` makes the master key current
- `factory_reset` kept `pairing` although the card drops every pairing on FACTORY RESET; it now clears it
- `sign_pinless` raised `InvalidStateError` when no secure channel was open, although applet 3.x signs PIN-less without one; it now sends SIGN unencrypted when no channel is open or lost, and through the channel when one is open
- `KeyCard.unblock_pin` sent a PUK or PIN that was not all digits; it now raises `ValueError` before sending when the PUK or PIN holds anything but the digits 0 to 9
- `store_data` and `get_data` raised `AttributeError` for a slot that was not a `StorageSlot`, such as the int 2, which applets 3.2 and 4.0.1 accept; they now take an int 0, 1 or 2, and any other value, such as the int 3 or a string, raises `ValueError` before sending
- `pair` with a secure channel open on a Secure Channel V1 card raised `InvalidResponseError` and left the channel out of step, so the next secured command failed with 6F05; it now raises `InvalidStateError` without sending while the card may hold a secure channel, open or lost, until `select()`, `factory_reset()`, an open the card refuses or a plain 6982 answer to a secured command ends that, and the channel keeps working
- `sign` raised `ValueError` on a raw signature reply (tag 0x80, r || s || recovery ID); it now gives the public key at the reply's recovery ID, 65 bytes as from the 0xA0 template, and raises `InvalidResponseError` for a signature or recovery ID that gives no key
- A Secure Channel V1 response that was too short, failed its MAC or had no status word raised `ValueError` and left the channel open; it now raises `InvalidResponseError` and closes the channel, as Secure Channel V2 does, so a command that needs the channel raises `SecureChannelNotOpenError` until one is opened again
- `KeyCard.pair` was typed to take the pairing secret as `bytes` only, although it also takes a passphrase as a string, as `init` and `change_pairing_secret` do; it is now typed `str | bytes`
- `get_data` returned the card's encrypted reply to a plain command as the data, and `get_challenge` on applet 3.x raised `InvalidResponseError` or, for 32 bytes, returned that reply, after a secure channel session closed on an error other than a plain 6982, or an open failed after sending: the card still held its channel. They now raise `InvalidStateError` without sending while the secure channel is lost
- `pair` after `open_secure_channel` failed after sending raised `InvalidResponseError` when the card had opened the channel; it now raises `InvalidStateError` without sending while the secure channel is lost, as it does while a session is open
- `init` sent a pairing secret given as bytes at any length. Applet 3.x reads the INIT data at fixed offsets, so it took a longer secret's bytes past the 32nd as the PIN and PUK retry limits and the Alternate PIN, took the retry limits and the Alternate PIN after a shorter secret as part of the secret, or refused the data with 6A80. `init` now raises `ValueError('Pairing secret must be 32 bytes')` before sending, as `pair` and `change_pairing_secret` do, where a secret too long for one APDU raised `ValueError('Data too long for single APDU')`
- `KeyCard.select` and `ApplicationInfo.parse` raised `IndexError` for an empty SELECT reply or the single byte 0x80; they now raise `InvalidResponseError`, as for any other malformed reply
- On Secure Channel V1, a secured command that the card answered with a plain 6982, as applet 3.x does after closing its channel when the command's MAC does not verify, left the session open: the commands sent through it after that failed, most with 6985 from the card and `get_data` with `ValueError`, until `select()` or `open_secure_channel()`. The session now closes, as it did on Secure Channel V2, and no secure channel is lost, so `get_data`, `get_challenge`, `sign_pinless` and `ident` are sent plain. The command still raises `APDUError` with 6982
- `verify_pin` and `unblock_pin` cleared `is_pin_verified` when the card answered with a plain 6982, as applets 3.2 and 4.x do after closing their channel when the command's MAC or tag does not verify, although the card had not looked at the PIN and kept it verified; they now leave `is_pin_verified` as it was
- `verify_pin` cleared `is_pin_verified` when it raised before sending anything, with no open secure channel or for a PIN that is not a string, although the card kept its PIN Verification; it now leaves `is_pin_verified` as it was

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


[unreleased]: https://github.com/mmlado/keycard-py/compare/v0.6.0...HEAD
[0.6.0]: https://github.com/mmlado/keycard-py/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/mmlado/keycard-py/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/mmlado/keycard-py/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/mmlado/keycard-py/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/mmlado/keycard-py/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/mmlado/keycard-py/releases/tag/v0.1.0
