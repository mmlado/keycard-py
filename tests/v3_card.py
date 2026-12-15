from hashlib import sha256, sha512
from os import urandom
from typing import Optional

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PublicFormat,
)

from keycard.apdu import APDUResponse

from tests.fakes import tlv

BLOCK = 16
EPHEMERAL_SLOT = 0xFF
DEFAULT_REPLY = (b'', 0x9000)
INITIALIZED_INS = frozenset({
    0x10, 0x11, 0x12, 0x13, 0x14, 0x20, 0x21, 0x22, 0xC0, 0xC1, 0xC2,
    0xCA, 0xD0, 0xD1, 0xD2, 0xD3, 0xD4, 0xE2, 0xF2, 0xFD,
})


def _pad(data: bytes) -> bytes:
    return data + b'\x80' + bytes(-(len(data) + 1) % BLOCK)


def _unpad(data: bytes) -> Optional[bytes]:
    stripped = data.rstrip(b'\x00')
    if not stripped.endswith(b'\x80') or len(data) - len(stripped) >= BLOCK:
        return None
    return stripped[:-1]


def aes_cbc(
        key: bytes, iv: bytes, data: bytes, decrypt: bool = False
) -> bytes:
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    context = cipher.decryptor() if decrypt else cipher.encryptor()
    return context.update(data) + context.finalize()


def cbc_mac_of(key: bytes, data: bytes) -> bytes:
    return aes_cbc(key, bytes(BLOCK), data)[-BLOCK:]


class _Refused(Exception):
    def __init__(self, sw: int) -> None:
        super().__init__(sw)
        self.sw = sw


class V3Card:
    """A minimal applet 3.2 simulation for Secure Channel V1 tests."""

    def __init__(self) -> None:
        self.replies: dict[int, tuple[bytes, int]] = {}
        self.version = (3, 2)
        # Applets 3.0 and 3.1.0 have 5; 3.1.1 and 3.1.2 have 100.
        self.pairing_slots = 10
        self.inner_apdus: list[bytes] = []
        # 3.2 answers any 6982 plain; False answers the table's in the channel.
        self.plain_6982 = True
        self._wipe()

    def _wipe(self) -> None:
        self.uid = urandom(16)
        self.key = ec.generate_private_key(ec.SECP256K1())
        self.pin: Optional[bytes] = None
        self.alt_pin = b''
        self.puk = b''
        self.pin_limit = self.pin_tries = 0
        self.puk_limit = self.puk_tries = 0
        self.pairing_secret = b''
        self.pairings: dict[int, bytes] = {}
        self._pair_slot: Optional[int] = None
        self._card_challenge = b''
        self._keys: Optional[tuple[bytes, bytes]] = None
        self._authenticated = False
        self._iv = bytes(BLOCK)

    @property
    def is_open(self) -> bool:
        return self._keys is not None and self._authenticated

    def connect(self) -> None:
        pass

    def disconnect(self) -> None:
        pass

    def send_apdu(self, apdu: bytes) -> APDUResponse:
        try:
            if self.pin is None:
                return self._process_init(apdu)
            return self._process(apdu)
        except _Refused as refused:
            if self.is_open and (refused.sw != 0x6982 or not self.plain_6982):
                return self._respond(b'', refused.sw)
            return APDUResponse(b'', refused.sw)

    def _process_init(self, apdu: bytes) -> APDUResponse:
        ins, data = apdu[1], apdu[5:5 + apdu[4]]
        if ins == 0xA4:
            return APDUResponse(tlv(0x80, self._public_key()), 0x9000)
        if ins == 0xFE:
            return self._init(data)
        if ins == 0x14:
            return APDUResponse(self._reply(ins), 0x9000)
        raise _Refused(0x6D00)

    def _process(self, apdu: bytes) -> APDUResponse:
        ins, p1, p2 = apdu[1], apdu[2], apdu[3]
        data = apdu[5:5 + apdu[4]]
        if ins == 0xA4:
            return self._select()
        if ins == 0x10:
            return self._open(p1, data)
        if ins == 0x11:
            return self._mutually_authenticate(apdu)
        if ins == 0x12:
            return self._pair(p1, p2, data)
        if ins == 0xFD:
            return self._factory_reset(p1, p2)
        if ins == 0x20:
            return self._respond(self._verify_pin(self._preprocess(apdu)))
        if ins == 0x22 and ins not in self.replies:
            return self._respond(self._unblock_pin(self._preprocess(apdu)))
        if ins == 0x13 and ins not in self.replies:
            self._preprocess(apdu)
            return self._respond(self._unpair(p1))
        # Only some development 3.x builds answer GET CHALLENGE.
        challenge = ins == 0x84 and ins in self.replies
        # 3.2 masks off the derivation source bits of SIGN's P1.
        plain = ins in (0xCA, 0x14) or (ins == 0xC0 and p1 & 0x3F == 0x03)
        if (plain or challenge) and not self.is_open:
            return APDUResponse(self._reply(ins), 0x9000)
        if ins not in INITIALIZED_INS and not challenge:
            raise _Refused(0x6D00)
        self._preprocess(apdu)
        return self._respond(self._reply(ins))

    def _reply(self, ins: int) -> bytes:
        data, sw = self.replies.get(ins, DEFAULT_REPLY)
        if sw != 0x9000:
            raise _Refused(sw)
        return data

    def _public_key(self) -> bytes:
        return self.key.public_key().public_bytes(
            Encoding.X962, PublicFormat.UncompressedPoint)

    def _shared_secret(self, public_key: bytes) -> bytes:
        try:
            peer = ec.EllipticCurvePublicKey.from_encoded_point(
                ec.SECP256K1(), public_key)
        except ValueError:
            raise _Refused(0x6A80)
        return self.key.exchange(ec.ECDH(), peer)

    def _select(self) -> APDUResponse:
        self._reset_channel()
        self._card_challenge = bytes(32)
        self.pairings.pop(EPHEMERAL_SLOT, None)
        free = sum(i not in self.pairings for i in range(self.pairing_slots))
        info = (
            tlv(0x8F, self.uid) + tlv(0x80, self._public_key())
            + tlv(0x02, bytes(self.version)) + tlv(0x02, bytes([free]))
            + tlv(0x8E, b'') + tlv(0x8D, b'\x1f')
        )
        return APDUResponse(tlv(0xA4, info), 0x9000)

    def _init(self, data: bytes) -> APDUResponse:
        if not data or len(data) < 1 + data[0] + BLOCK:
            raise _Refused(0x6A80)
        end = 1 + data[0]
        secret = self._shared_secret(data[1:end])
        ciphertext = data[end + BLOCK:]
        if len(ciphertext) % BLOCK:
            raise _Refused(0x6F00)
        iv = data[end:end + BLOCK]
        plain = _unpad(aes_cbc(secret, iv, ciphertext, True))
        if plain is None:
            raise _Refused(0x6F00)
        if len(plain) not in (50, 52, 58) or not plain[:18].isdigit():
            raise _Refused(0x6A80)
        pin_limit, puk_limit = plain[50:52] if len(plain) > 50 else (3, 5)
        if pin_limit not in range(2, 11) or puk_limit not in range(3, 13):
            raise _Refused(0x6A80)
        self.pairing_secret = plain[18:50]
        self.key = ec.generate_private_key(ec.SECP256K1())
        self.pin, self.puk = plain[:6], plain[6:18]
        # Without an Alternate PIN, 3.2 takes the first 6 PUK digits.
        self.alt_pin = plain[52:58] if len(plain) == 58 else plain[6:12]
        self.pin_limit = self.pin_tries = pin_limit
        self.puk_limit = self.puk_tries = puk_limit
        return APDUResponse(b'', 0x9000)

    def _pair(self, p1: int, p2: int, data: bytes) -> APDUResponse:
        if self.is_open:
            raise _Refused(0x6985)
        if len(data) != 32:
            raise _Refused(0x6A80)
        if p1 == 0x00:
            return self._pair_first_step(p2, data)
        if p1 == 0x01 and self._pair_slot is not None:
            return self._pair_last_step(self._pair_slot, data)
        raise _Refused(0x6A86)

    def _pair_first_step(self, p2: int, challenge: bytes) -> APDUResponse:
        free = [i for i in range(self.pairing_slots) if i not in self.pairings]
        slot = free[0] if free and p2 != 0x01 else None
        if slot is None and p2 == 0x02:
            raise _Refused(0x6A84)
        self._pair_slot = EPHEMERAL_SLOT if slot is None else slot
        self._card_challenge = urandom(32)
        cryptogram = sha256(self.pairing_secret + challenge).digest()
        return APDUResponse(cryptogram + self._card_challenge, 0x9000)

    def _pair_last_step(self, slot: int, cryptogram: bytes) -> APDUResponse:
        self._pair_slot = None
        expected = sha256(self.pairing_secret + self._card_challenge)
        if cryptogram != expected.digest():
            raise _Refused(0x6982)
        salt = urandom(32)
        self.pairings[slot] = sha256(self.pairing_secret + salt).digest()
        return APDUResponse(bytes([slot]) + salt, 0x9000)

    def _unpair(self, slot: int) -> bytes:
        if slot != EPHEMERAL_SLOT and slot >= self.pairing_slots:
            raise _Refused(0x6A86)
        self.pairings.pop(slot, None)
        return b''

    def _open(self, slot: int, data: bytes) -> APDUResponse:
        self._pair_slot = None
        self._authenticated = False
        pairing_key = self.pairings.get(slot)
        if pairing_key is None:
            raise _Refused(0x6A86)
        secret = self._shared_secret(data)
        salt_and_iv = urandom(32 + BLOCK)
        keys = sha512(secret + pairing_key + salt_and_iv[:32]).digest()
        self._keys = keys[:32], keys[32:]
        self._iv = salt_and_iv[32:]
        return APDUResponse(salt_and_iv, 0x9000)

    def _mutually_authenticate(self, apdu: bytes) -> APDUResponse:
        if self._keys is None:
            raise _Refused(0x6985)
        repeat, self._authenticated = self._authenticated, True
        challenge = self._preprocess(apdu)
        if repeat:
            raise _Refused(0x6985)
        if len(challenge) != 32:
            self._reset_channel()
            raise _Refused(0x6982)
        return self._respond(urandom(32))

    def _verify_pin(self, pin: bytes) -> bytes:
        if len(pin) != 6 or not pin.isdigit():
            raise _Refused(0x6A80)
        if self.pin_tries and pin in (self.pin, self.alt_pin):
            self.pin_tries = self.pin_limit
            return b''
        self.pin_tries = max(self.pin_tries - 1, 0)
        raise _Refused(0x63C0 | self.pin_tries)

    def _unblock_pin(self, data: bytes) -> bytes:
        if self.pin_tries:
            raise _Refused(0x6985)
        if len(data) != 18 or not data.isdigit():
            raise _Refused(0x6A80)
        if not (self.puk_tries and data[:12] == self.puk):
            self.puk_tries = max(self.puk_tries - 1, 0)
            raise _Refused(0x63C0 | self.puk_tries)
        self.puk_tries = self.puk_limit
        self.pin, self.pin_tries = data[12:], self.pin_limit
        return b''

    def _factory_reset(self, p1: int, p2: int) -> APDUResponse:
        if (p1, p2) != (0xAA, 0x55):
            raise _Refused(0x6A86)
        self._wipe()
        return APDUResponse(b'', 0x9000)

    def _reset_channel(self) -> None:
        self._keys = None
        self._authenticated = False

    def _preprocess(self, apdu: bytes) -> bytes:
        if not self.is_open or self._keys is None:
            raise _Refused(0x6985)
        enc_key, mac_key = self._keys
        mac, ciphertext = apdu[5:5 + BLOCK], apdu[5 + BLOCK:5 + apdu[4]]
        if apdu[4] < BLOCK or len(ciphertext) % BLOCK:
            raise _Refused(0x6F05)
        if cbc_mac_of(mac_key, apdu[:5] + bytes(11) + ciphertext) != mac:
            self._reset_channel()
            raise _Refused(0x6982)
        iv, self._iv = self._iv, mac
        plain = _unpad(aes_cbc(enc_key, iv, ciphertext, decrypt=True))
        if plain is None:
            raise _Refused(0x6F05)
        self.inner_apdus.append(apdu[:4] + bytes([len(plain)]) + plain)
        return plain

    def _respond(self, data: bytes, sw: int = 0x9000) -> APDUResponse:
        assert self._keys is not None
        enc_key, mac_key = self._keys
        plain = _pad(data + sw.to_bytes(2, 'big'))
        ciphertext = aes_cbc(enc_key, self._iv, plain)
        length = (len(ciphertext) + BLOCK) & 0xFF
        header = bytes([length]) + bytes(15)
        self._iv = cbc_mac_of(mac_key, header + ciphertext)
        return APDUResponse(self._iv + ciphertext, 0x9000)
