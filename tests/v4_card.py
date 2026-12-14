import contextlib
from hashlib import sha256
from typing import Optional

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import Prehashed
from cryptography.hazmat.primitives.ciphers.aead import AESCCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PublicFormat,
)

from keycard.apdu import APDUResponse

from tests.fakes import tlv
from tests.identity_helpers import CardIdentity, make_card_identity

LABEL = b'sc_v2_ccm'
TAG_SIZE = 8
PIN_TRIES = 3
MASTER_PUBLIC_KEY = b'\x04' + bytes(range(64))


class V4Card:
    """A minimal applet 4.0 simulation for Secure Channel V2 tests."""

    def __init__(self, identity: Optional[CardIdentity] = None) -> None:
        self.identity = identity or make_card_identity()
        self.channel: Optional[tuple[AESCCM, AESCCM]] = None
        self.counter = 0
        self.pin: Optional[bytes] = None
        self.puk: Optional[bytes] = None
        self.pin_tries = 0
        self.lee_mode = False
        self.wrong_puk_sw = 0x63C4
        self.inner_apdus: list[bytes] = []
        self.replies: dict[int, tuple[bytes, int]] = {}
        self.data: dict[int, bytes] = {}
        self.sign_transcript = True
        self.ephemeral_public_key: Optional[bytes] = None

    def connect(self) -> None:
        pass

    def disconnect(self) -> None:
        pass

    def select_response(self) -> bytes:
        status = 0x00
        if self.pin is not None:
            status = 0x10 | self.pin_tries | (0x20 if self.lee_mode else 0)
        inner = (
            tlv(0x02, b'\x04\x00') + tlv(0x8C, bytes([status]))
            + tlv(0x8E, b'') + tlv(0x8D, b'\x1f')
            + tlv(0x8A, self.identity.certificate)
        )
        return tlv(0xA4, inner)

    def send_apdu(self, apdu: bytes) -> APDUResponse:
        ins, lc = apdu[1], apdu[4]
        data = apdu[5:5 + lc]
        if ins == 0xA4:
            self.channel = None
            return APDUResponse(self.select_response(), 0x9000)
        if ins == 0x10:
            return self._open(data)
        if ins == 0x18 and self.channel is not None:
            return self._secured(data)
        if ins == 0xFD:
            self.pin, self.channel = None, None
            return APDUResponse(b'', 0x9000)
        return APDUResponse(b'', 0x6985)

    def _open(self, data: bytes) -> APDUResponse:
        salt, client_public_key = data[:32], data[32:97]
        ephemeral = ec.generate_private_key(ec.SECP256K1())
        card_public_key = self.ephemeral_public_key or (
            ephemeral.public_key().public_bytes(
                Encoding.X962, PublicFormat.UncompressedPoint))
        peer = ec.EllipticCurvePublicKey.from_encoded_point(
            ec.SECP256K1(), client_public_key)
        okm = HKDF(
            algorithm=hashes.SHA256(), length=32, salt=salt, info=LABEL
        ).derive(ephemeral.exchange(ec.ECDH(), peer))
        self.channel = (
            AESCCM(okm[:16], TAG_SIZE), AESCCM(okm[16:], TAG_SIZE))
        self.counter = 0

        transcript = LABEL + salt + client_public_key + card_public_key
        if not self.sign_transcript:
            transcript += b'tampered'
        signature = self.identity.private_key.sign(
            sha256(transcript).digest(), ec.ECDSA(Prehashed(hashes.SHA256())))
        return APDUResponse(card_public_key + signature, 0x9000)

    def _secured(self, data: bytes) -> APDUResponse:
        assert self.channel is not None
        h2c, c2h = self.channel
        nonce = self.counter.to_bytes(13, 'big')
        inner: Optional[bytes] = None
        if len(data) >= 5 + TAG_SIZE:
            with contextlib.suppress(InvalidTag):
                inner = h2c.decrypt(nonce, data, None)
        if inner is None or inner[4] != len(inner) - 5:
            self.channel = None
            return APDUResponse(b'', 0x6982)
        self.inner_apdus.append(inner)
        payload, sw = self._handle(inner)
        response = c2h.encrypt(nonce, payload + sw.to_bytes(2, 'big'), None)
        self.counter += 1
        return APDUResponse(response, 0x9000)

    def _handle(self, inner: bytes) -> tuple[bytes, int]:
        ins, lc = inner[1], inner[4]
        data = inner[5:5 + lc]
        if ins in self.replies:
            return self.replies[ins]
        if ins == 0xFE:
            self.pin, self.puk = data[:6], data[6:18]
            self.pin_tries = PIN_TRIES
            return b'', 0x9000
        if ins == 0x22:
            if self.pin_tries:
                return b'', 0x6985
            if data[:12] != self.puk:
                return b'', self.wrong_puk_sw
            self.pin, self.pin_tries = data[12:], PIN_TRIES
            return b'', 0x9000
        if ins == 0x20:
            return self._verify_pin(data)
        if ins == 0x84:
            return bytes(inner[2]), 0x9000
        if ins == 0xCA:
            offset = 4 * inner[3]
            return self.data.get(inner[2], b'')[offset:offset + 244], 0x9000
        if ins == 0xC2 and not data:
            return tlv(0xA1, tlv(0x80, MASTER_PUBLIC_KEY)), 0x9000
        if ins == 0xF2:
            status = tlv(0x02, bytes([self.pin_tries])) + tlv(
                0x02, b'\x05') + tlv(0x01, b'\x00')
            return tlv(0xA3, status), 0x9000
        return b'', 0x6D00

    def _verify_pin(self, pin: bytes) -> tuple[bytes, int]:
        if len(pin) != 6 or not pin.isdigit():
            return b'', 0x6A80
        if self.pin_tries and pin == self.pin:
            self.pin_tries = PIN_TRIES
            return b'', 0x9000
        self.pin_tries = max(self.pin_tries - 1, 0)
        return b'', 0x63C0 | self.pin_tries
