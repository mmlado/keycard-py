from dataclasses import dataclass
from typing import Optional

from cryptography.hazmat.primitives.asymmetric.utils import (
    encode_dss_signature,
)
from ecdsa import VerifyingKey, util, SECP256k1
from ecdsa.numbertheory import SquareRootError

from ..constants import SigningAlgorithm
from ..exceptions import InvalidResponseError
from .tlv import Template


@dataclass
class SignatureResult:
    """
    A signature from SIGN and the public key that verifies it.

    Attributes:
        algo (SigningAlgorithm): The algorithm asked for.
        r (bytes): r, or R.x for Schnorr, 32 bytes.
        s (bytes): s, 32 bytes.
        public_key (bytes): The signing key, uncompressed.
        recovery_id (Optional[int]): The y parity of R for ECDSA; None for
            Schnorr.
    """
    algo: SigningAlgorithm
    r: bytes
    s: bytes
    public_key: bytes
    recovery_id: Optional[int] = None

    @classmethod
    def parse(
        cls,
        data: bytes,
        digest: bytes,
        algo: SigningAlgorithm
    ) -> 'SignatureResult':
        """
        Reads a SIGN reply: the 0xA0 template, or a raw 0x80 r || s ||
        recovery ID.

        Args:
            data (bytes): The reply.
            digest (bytes): The digest that was signed.
            algo (SigningAlgorithm): The algorithm asked for.

        Raises:
            InvalidResponseError: If the reply is malformed, holds another
                kind of signature than asked for, or gives no public key or
                recovery ID for the signature.
        """
        reply = Template(data)
        if data[:1] == b'\x80':
            if algo == SigningAlgorithm.SCHNORR_BIP340:
                raise InvalidResponseError(
                    'Card answered a Schnorr request without a Schnorr '
                    'signature')
            raw = reply.require(0x80, length=65)
            r, s, recovery_id = raw[:32], raw[32:64], raw[64]
            public_keys = _recover(r, s, digest)
            if recovery_id >= len(public_keys):
                raise InvalidResponseError(
                    f'No public key for recovery ID {recovery_id}')
            return cls(algo, r, s, public_keys[recovery_id], recovery_id)

        template = reply.template(0xA0)
        schnorr = template.get(0x88, length=64)
        if algo == SigningAlgorithm.SCHNORR_BIP340:
            if schnorr is None:
                raise InvalidResponseError(
                    'Card answered a Schnorr request without a Schnorr '
                    'signature')
            public_key = template.require(0x80)
            return cls(algo, schnorr[:32], schnorr[32:], public_key)
        if schnorr is not None:
            raise InvalidResponseError(
                'Card answered a request for another algorithm with a '
                'Schnorr signature')

        r, s = _ecdsa_fields(template.require(0x30))
        public_key = template.require(0x80)
        public_keys = _recover(r, s, digest)
        if public_key not in public_keys:
            raise InvalidResponseError(
                'Signature does not verify with the public key in the reply')
        return cls(algo, r, s, public_key, public_keys.index(public_key))

    @property
    def signature(self) -> bytes:
        return self.r + self.s

    @property
    def signature_der(self) -> bytes:
        return encode_dss_signature(
            int.from_bytes(self.r, 'big'),
            int.from_bytes(self.s, 'big'),
        )


def _ecdsa_fields(sequence: bytes) -> tuple[bytes, bytes]:
    # The applet writes n - S into the 32 bytes S had, so a small one keeps
    # leading zeros, which DER forbids; read the fields as plain numbers.
    integers = Template(sequence).all(0x02)
    if (
        len(integers) != 2
        or sum(len(value) + 2 for value in integers) != len(sequence)
        or any(not value or value[0] & 0x80 for value in integers)
    ):
        raise InvalidResponseError(
            'Expected two non-negative INTEGER fields in an ECDSA signature')
    r, s = (int.from_bytes(value, 'big') for value in integers)
    if r >= 2 ** 256 or s >= 2 ** 256:
        raise InvalidResponseError('ECDSA signature field over 32 bytes')
    return r.to_bytes(32, 'big'), s.to_bytes(32, 'big')


def _recover(r: bytes, s: bytes, digest: bytes) -> list[bytes]:
    """The public keys that verify r and s; key i has R with y parity i."""
    order = SECP256k1.order
    r_value, s_value = int.from_bytes(r, 'big'), int.from_bytes(s, 'big')
    if not (0 < r_value < order and 0 < s_value < order):
        return []
    try:
        keys = VerifyingKey.from_public_key_recovery_with_digest(
            encode_dss_signature(r_value, s_value),
            digest,
            SECP256k1,
            sigdecode=util.sigdecode_der)
    # ecdsa raises TypeError when a candidate key is the point at infinity.
    except (SquareRootError, TypeError):
        return []
    return [b'\x04' + key.to_string() for key in keys]
