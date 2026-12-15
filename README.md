[![License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE) [![Python](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/) [![codecov](https://codecov.io/gh/mmlado/keycard-py/branch/main/graph/badge.svg)](https://codecov.io/gh/mmlado/keycard-py) [![PyPI version](https://img.shields.io/pypi/v/keycard.svg)](https://pypi.org/project/keycard/) [![PyPI Downloads](https://static.pepy.tech/personalized-badge/keycard?period=total&units=INTERNATIONAL_SYSTEM&left_color=BLACK&right_color=GREEN&left_text=downloads)](https://pepy.tech/projects/keycard) [![Build status](https://github.com/mmlado/keycard-py/actions/workflows/test.yml/badge.svg)](https://github.com/mmlado/keycard-py/actions/workflows/test.yml) [![Documentation](https://img.shields.io/badge/docs-gh--pages-blue.svg)](https://mmlado.github.io/keycard-py/) ![stars](https://img.shields.io/github/stars/mmlado/keycard-py.svg?style=social) ![lastcommit](https://img.shields.io/github/last-commit/mmlado/keycard-py.svg) ![numcontributors](https://img.shields.io/github/contributors-anon/mmlado/keycard-py.svg)

A minimal, clean, fully native Python SDK for communicating with [Keycard](https://keycard.tech) smart cards. One `KeyCard` object works with applet 3.x and 4.x; it picks the matching secure channel when the card is selected.

[Documentation](https://deepwiki.com/mmlado/keycard-py) · [API reference](https://mmlado.github.io/keycard-py/)

## Requirements

- Python 3.10 or higher; tested on 3.10 to 3.14
- A PC/SC smart card reader. On Linux, run the `pcscd` service; building `pyscard` from source also needs `libpcsclite-dev`.

## Installation

```bash
pip install keycard
```

The package is published on PyPI as `keycard` (repo name is keycard-py).

### From source

```bash
git clone https://github.com/mmlado/keycard-py.git
cd keycard-py
python -m venv venv
source venv/bin/activate
pip install -e .
pytest
```

## Usage

### Connect and select

```python
from keycard import KeyCard

with KeyCard() as card:
    card.select()
    print(card.version)         # e.g. (4, 0)
    print(card.is_initialized)
```

`card.state` is a `CardState` with what is known of the card from SELECT and the later commands; properties such as `version`, `is_initialized` and `pin_tries_left` read it.

`KeyCard()` uses the first PC/SC reader. For another reader, give a `Transport` its name or its index:

```python
from keycard import KeyCard
from keycard.transport import Transport, reader_names

print(reader_names())  # e.g. ['ACS ACR122U PICC Interface 00 00']

with KeyCard(Transport(reader='ACS ACR122U')) as card:
    card.select()
```

The start of a name is enough when only one reader has it; otherwise connecting raises `TransportError` with the names of the readers. The index of a reader can change when readers are plugged in or removed. So can the first of the two numbers that pcsc-lite puts at the end of a name, so leave the numbers out where you can.

`Transport.connect` takes a name or an index too, for that connection only.

`KeyCard` and `IdentApplet` take any object with `connect`, `disconnect` and `send_apdu` (`keycard.transport.CardTransport`), so a transport of your own, such as one for a card simulator, works too.

A `Transport` connects in shared mode, in which other programs can send APDUs to the card while the connection is open. `Transport(exclusive=True)` connects in exclusive mode: no other program can connect to the reader until it disconnects, and its own connect raises `CardInUseError` while another program has the card open. Disconnecting powers the card down in both modes.

A card can have more than one instance of the applet. `select` takes the index of one, 1 to 255, which is the last byte of its AID; without it, the card chooses:

```python
card.select(instance=2)
```

Give the same `instance` to every later `select` of that instance, such as the one after `init` on a 3.x card. Each instance has its own PIN, PUK, keys, public data and pairings. All of them share the NDEF and Cash data and the Identity Certificate. Selecting another `instance` than the last `select` did sets `card.pairing` to `None`, so store a new pairing first, and assign the pairing of the other instance after selecting it.

The examples below continue with a selected `card`.

### Open a secure channel: applet 4.x

When the secure channel opens, the card proves it is genuine with its Identity Certificate, which must be signed by a trusted Keycard CA. The official CA is trusted by default; any other card raises `UntrustedCardError`.

```python
PIN = '123456'
PUK = '987654321098'

if not card.is_initialized:
    card.init(PIN, PUK)  # opens the secure channel itself
else:
    card.open_secure_channel()

card.verify_pin(PIN)     # False on a wrong PIN
```

`init` also takes `pin_retries`, `puk_retries` and an `alt_pin`. Without `alt_pin`, the card uses the first 6 digits of the PUK as the Alternate PIN. PIN verification tries the Alternate PIN first, so if the PUK starts with the PIN, `verify_pin(PIN)` unlocks the alternate keys instead of the main ones.

Development cards carry a certificate from the Test CA (see `tools/load_test_identity.py`). Trust it only during development, since anyone can sign with it:

```python
from keycard import KeyCard, constants

card = KeyCard(ca_public_keys=[
    constants.OFFICIAL_CA_PUBLIC_KEY,
    constants.TEST_CA_PUBLIC_KEY,
])
```

A new card has no Identity Certificate, and applet 4.x answers nothing until it has one. The Ident applet on the card takes one, once, with the private key of its Identity Key:

```python
from keycard.ident_applet import IdentApplet, create_identity
from keycard.transport import Transport

applet = IdentApplet(Transport())
if applet.select() is None:  # the certificate, or None
    certificate, private_key = create_identity(ca_private_key)
    applet.store(certificate, private_key)
```

Selecting the Ident applet deselects the Keycard applet, so call `card.select()` again afterwards.

### Open a secure channel: applet 3.x

3.x cards need a pairing, a shared key stored in one of the card's pairing slots. Pair once with the pairing secret set at `init`, and keep the result for later sessions:

```python
PAIRING_SECRET = 'my pairing secret'

if not card.is_initialized:
    card.init(PIN, PUK, PAIRING_SECRET)
    card.select()

pairing = card.pair(PAIRING_SECRET)  # Pairing(slot, key): store it
card.open_secure_channel()
card.verify_pin(PIN)
```

In a later session, reuse the stored pairing instead of pairing again:

```python
from keycard.pairing import Pairing

card.pairing = Pairing(slot, key)
card.open_secure_channel()
```

The card has a limited number of pairing slots; `card.unpair(slot)` frees one, and `card.unpair_others()` frees all but the one of `card.pairing`. A factory reset drops every pairing on the card: `factory_reset()` sets `pairing` to `None`, so pair again after `init`.

### Keys

Generate a key on the card, or load one from a BIP-39 mnemonic. The passphrase goes into the seed, so the card never sees it:

```python
from mnemonic import Mnemonic  # pip install mnemonic
from keycard.constants import LoadKeyType

card.generate_key()

seed = Mnemonic.to_seed('<your twelve or twenty-four words>', passphrase='')
card.load_key(LoadKeyType.BIP39_SEED, bip39_seed=seed)
```

The card can also generate the mnemonic, returning word indexes:

```python
indexes = card.generate_mnemonic()
words = ' '.join(Mnemonic('english').wordlist[i] for i in indexes)
```

Export a public key:

```python
from keycard.constants import DerivationOption

exported = card.export_key(
    DerivationOption.DERIVE, public_only=True, keypath="m/44'/60'/0'/0/0")
exported.public_key  # 65-byte uncompressed point
```

An extended public key adds the chain code, which derives the public keys of the non-hardened children without the card. The card gives none for the master key:

```python
exported = card.export_extended_public_key("m/44'/60'/0'")
exported.public_key, exported.chain_code
```

### Sign

```python
from hashlib import sha256

digest = sha256(b'message').digest()

result = card.sign(digest)  # the current key on 3.x, the master key on 4.x
result = card.sign_with_path(digest, "m/44'/60'/0'/0/0")

result.signature     # r || s, 64 bytes
result.signature_der
result.recovery_id
result.public_key
```

BIP-340 Schnorr signatures (applet 4.x) take an optional 32-byte tweak that the card adds to the private key, such as a BIP-341 Taproot tweak. `result.public_key` is the untweaked key:

```python
from keycard.constants import SigningAlgorithm

result = card.sign_with_path(
    digest,
    "m/86'/0'/0'/0/0",
    algorithm=SigningAlgorithm.SCHNORR_BIP340,
    tweak=tweak,
)
```

### Card metadata

Clients keep the card's name and the numbers of its wallets in the card's public data slot:

```python
from keycard.parsing.metadata import Metadata

card.store_data(Metadata('My card', wallets={0, 1, 2}).to_bytes())

metadata = Metadata.parse(card.get_data())
metadata.name     # 'My card'
metadata.wallets  # {0, 1, 2}
```

The name can have up to 20 bytes in UTF-8. `get_data()` returns `b''` for a card without metadata, for which `parse` raises `InvalidResponseError`.

### Applet 4.x features

```python
card.get_challenge(32)  # random bytes from the card

# BIP-85 entropy, here for a 12-word English mnemonic
card.export_bip85("m/83696968'/39'/0'/12'/0'", 16)

# Raw ECDH secret; run it through your protocol's KDF
card.ecdh(peer_public_key, "m/44'/1237'/0'/0/0")
```

ECDH works only under the NIP-44 (`m/44'/1237'`) and EIP-1581 (`m/43'/60'/1581'`) paths, at least 5 levels deep. The peer key can be a 65-byte uncompressed point, a 33-byte compressed point or a 32-byte x-only key as Nostr uses; an x-only key is lifted to the even-Y point, which gives the same secret. For example, a NIP-44 conversation key with a Nostr peer:

```python
import hmac
from hashlib import sha256

shared_x = card.ecdh(bytes.fromhex(peer_pubkey_hex), "m/44'/1237'/0'/0/0")
conversation_key = hmac.new(b'nip44-v2', shared_x, sha256).digest()
```

Loading a seed in LEE mode also derives the [LEE](https://github.com/logos-blockchain/logos-execution-zone) keys:

```python
card.load_key(LoadKeyType.LEE_SEED, bip39_seed=seed)
assert card.is_lee_mode
keys = card.export_lee("m/0'")  # ask, nsk, vsk_d, vsk_z
```

`card.is_lee_mode` says whether the card is in LEE mode. SELECT reports it, `load_key` with `LEE_SEED` turns it on, and loading another key type, `generate_key`, `remove_key` and `factory_reset` turn it off.

### Differences between 3.x and 4.x

| | 3.x | 4.x |
| --- | --- | --- |
| Secure channel | Pairing, Secure Channel V1 | Secure Channel V2; the card is checked against trusted Keycard CAs |
| Current key, `derive_key`, PIN-less signing | Yes | No |
| Schnorr, LEE, BIP-85, ECDH, GET CHALLENGE | No | Yes |

On a 3.x card, a Schnorr signature, `export_lee`, `export_bip85` and `ecdh` raise `UnsupportedByAppletError` before anything is sent. Loading a LEE seed and GET CHALLENGE still go to the card, which refuses them with `APDUError` and its status word.

Calls that 4.x does not have raise `UnsupportedByAppletError` there, before anything is sent: `pair`, `unpair`, `unpair_others`, `ident`, `derive_key`, `set_pinless_path`, `change_pairing_secret`, `get_key_path`, `sign_pinless`, `sign_with_path` with `make_current=True`, and `export_key` with `make_current=True` or `DERIVE_AND_MAKE_CURRENT`. `export_current_key` and `sign` without a path use the master key on 4.x.

### Errors

All errors derive from `keycard.exceptions.KeyCardError`:

- `APDUError`: the card returned a failure; the status word is in `.sw`
- `WrongPINError`, `WrongPUKError`: the PIN or the PUK is wrong; both are an `APDUError`, and `tries_left` says how many tries the card still allows. A wrong PUK makes `unblock_pin` raise `WrongPUKError`. A wrong PIN makes `verify_pin` return `False` while tries are left and raise `PINBlockedError`, a `WrongPINError`, when none are. `KeyCard` then also keeps the tries left in `pin_tries_left` or `puk_tries_left`
- `PINBlockedError`, `PUKBlockedError`: the PIN or the PUK has no tries left; they are a `WrongPINError` and a `WrongPUKError` with `tries_left` 0
- `InvalidStateError`: a precondition isn't met. Opening a Secure Channel V1 channel without a Pairing and `pair` while the card may hold a secure channel raise it itself, as do `get_data`, `get_challenge`, `sign_pinless` and `ident` when they would send in plain while the secure channel is lost; the other needs a command checks, and `send_secure_apdu`, each raise their own subclass, so `except InvalidStateError` catches them all:
  - `NotSelectedError`: the card is not selected
  - `NotInitializedError`: the card is not initialized
  - `SecureChannelNotOpenError`: a command needs an open secure channel, or `send_secure_apdu` has none
  - `PINNotVerifiedError`: a command needs a verified PIN
  - `UnsupportedByAppletError`: a Secure Channel V1 command or option on a Secure Channel V2 card, `ident` there, or a Schnorr signature, `export_lee`, `export_bip85` or `ecdh` before applet 4.0, each before sending; loading a LEE seed and GET CHALLENGE still go to the card
- `UntrustedCardError`: the card's Identity Certificate isn't signed by a trusted CA
- `InvalidResponseError`: the card's response is malformed
- `TransportError`: no reader found
- `CardInUseError`: another program holds the card, so the connect was refused; it is a `TransportError`

### Example script

[`example/example.py`](example/example.py) walks through the commands on a 3.x or 4.x card. It factory-resets the card first, so use a test card. It needs the `mnemonic` package.

## Development

```bash
pip install -e '.[dev]'
pytest
flake8 keycard tests
mypy keycard
```

Hardware tests run against a real card only when asked. `KEYCARD_READER` is the reader index; tests that factory-reset the card also need `KEYCARD_DESTRUCTIVE=1`:

```bash
KEYCARD_READER=0 pytest tests/hardware
KEYCARD_READER=0 KEYCARD_DESTRUCTIVE=1 pytest tests/hardware
```

4.x development cards need a Test CA certificate, provisioned with `python tools/load_test_identity.py`.

The same tests run without a card against the applet in jCardSim, built from its source at 3.2, 4.0 and 4.0.1. This needs git and a JDK (11, 17 and 21 work), and CI runs it too:

```bash
python tools/simulator.py
```

At 4.0 it leaves out `test_lee_root_key`: that applet gets the master key wrong in LEE mode, which 4.0.1 fixes.

`KEYCARD_SIMULATOR=<host:port>` points `pytest tests/hardware` at a simulator that is already serving; the destructive tests then run without `KEYCARD_DESTRUCTIVE`.

## License

MIT

## Contributions

Contributions are welcome as this SDK grows.
