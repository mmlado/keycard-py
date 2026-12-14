# keycard-py

Python client library for the Keycard smart card applet, covering applet versions 3.x and 4.x through a single card object.

## Language

### Card identity

**Identity Certificate**:
The 98-byte certificate, issued at provisioning, that binds a card's Identity Key to a Keycard CA.
_Avoid_: factory certificate, ident cert, card cert

**Identity Key**:
The card's own key pair, certified by its Identity Certificate, which proves the card is genuine when a secure channel is opened.
_Avoid_: ident key, authentikey

**Keycard CA**:
The key that signs Identity Certificates; cards in the field carry certificates from the official one.
_Avoid_: root key, issuer

**Test CA**:
The publicly known Keycard CA used by upstream tests and tools to provision development cards; it proves nothing about genuineness.
_Avoid_: dev CA, fake CA

**Trusted Identity Key**:
A specific card's Identity Key that the client accepts even when its certificate is not signed by a trusted Keycard CA.
_Avoid_: whitelisted card key

### Communication

**Transport**:
The link that carries APDUs between the client and one card, such as a PC/SC reader or a card simulator; a secure channel runs on top of it.
_Avoid_: reader, connection

### Secure channel

**Secure Channel V1**:
The encrypted session used by applet 3.x, which requires a prior Pairing.
_Avoid_: old channel, SC1

**Secure Channel V2**:
The encrypted session used by applet 4.x; pairing-less, and the card proves its identity with its Identity Key.
_Avoid_: new channel, CCM channel

**Pairing**:
A long-lived shared key between one client and one 3.x card, stored in one of the card's pairing slots; a factory reset drops every one. Does not exist on 4.x.

**Pairing Secret**:
The secret, set at initialization and changeable later, that a client must know to create a Pairing with a 3.x card: 32 bytes, or a passphrase that stands for them. Does not exist on 4.x.
_Avoid_: shared secret, pairing password

**Lost Secure Channel**:
A secure channel the card may still hold open while the client has no session for it, as after a transport error. It ends when the applet is selected again, a channel opens, the card refuses an open, the card loses power, or the card is factory reset. A secured command the card answers with a plain 6982 leaves none: the card reset its channel before answering.
_Avoid_: dropped channel, stale session

### Credentials

**Alternate PIN**:
An optional second PIN set at initialization; verifying it instead of the main PIN unlocks a different key hierarchy derived from the same seed.
_Avoid_: duress PIN, alt PIN, decoy PIN

**PIN Verification**:
The card's acceptance of a right PIN, which lasts until a wrong PIN, until the applet is selected again, until the card loses power, or until a factory reset. Opening or losing a secure channel, or changing the PIN, does not end it.
_Avoid_: PIN session, unlocked card

### Keys

**Current Key**:
On 3.x, the derived key the card keeps selected between commands for signing and export. Does not exist on 4.x, where every operation names its key path.
_Avoid_: active key

**Key Path**:
The BIP-32 path of a key, written from the master key (m/44'/60'/0'/0/0), from the parent of the Current Key (../0) or from the Current Key (./0 or 0). Applet 4.0 and later take key paths from the master key only.
_Avoid_: derivation path

**LEE Mode**:
On 4.x, the state a card enters when a seed is loaded for LEE; the card then derives LEE keys alongside its BIP-32 keys. Loading any other key, generating or removing a key, or a factory reset leaves it.
