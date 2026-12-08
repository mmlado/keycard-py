from dataclasses import dataclass
from typing import Optional

from cryptography.hazmat.primitives.asymmetric.utils import (
    encode_dss_signature,
)
from ecdsa import VerifyingKey, util, SECP256k1
from ecdsa.numbertheory import SquareRootError

from ..constants import SigningAlgorithm


@dataclass
class SignatureResult:
    algo: SigningAlgorithm
    r: bytes
    s: bytes
    recovery_id: Optional[int] = None
    public_key: Optional[bytes] = None

    def __init__(
        self,
        digest: bytes,
        algo: SigningAlgorithm,
        r: int,
        s: int,
        recovery_id: Optional[int] = None,
        public_key: Optional[bytes] = None
    ) -> None:
        self.algo = algo
        self.r = r.to_bytes(32, 'big')
        self.s = s.to_bytes(32, 'big')
        if algo == SigningAlgorithm.SCHNORR_BIP340:
            if public_key is None:
                raise ValueError("Public key not returned from card")
            self.public_key = public_key
            self.recovery_id = None
            return

        if public_key is None and recovery_id is None:
            raise ValueError(
                "Public key and recovery id not returned from card")

        if public_key is None:
            self.recovery_id = recovery_id
            self.public_key = self._recover_public_key(digest)
        else:
            self.public_key = public_key
            self.recovery_id = (
                recovery_id
                if recovery_id is not None
                else self._recover_v(digest)
            )

    @property
    def signature(self) -> bytes:
        return self.r + self.s

    @property
    def signature_der(self) -> bytes:
        return encode_dss_signature(
            int.from_bytes(self.r, 'big'),
            int.from_bytes(self.s, 'big'),
        )

    def _recover_public_key(self, digest: bytes) -> bytes:
        if self.recovery_id is None:
            raise ValueError("Recovery ID is required for public key recovery")

        no_key = ValueError(
            f"No public key for recovery ID {self.recovery_id}")
        r = int.from_bytes(self.r, 'big')
        s = int.from_bytes(self.s, 'big')
        if not (0 < r < SECP256k1.order and 0 < s < SECP256k1.order):
            raise no_key
        try:
            # Candidate i is the key whose R has y parity i.
            public_keys = VerifyingKey.from_public_key_recovery_with_digest(
                self.signature_der,
                digest,
                SECP256k1,
                sigdecode=util.sigdecode_der)
        except SquareRootError as e:
            raise no_key from e
        if not 0 <= self.recovery_id < len(public_keys):
            raise no_key
        public_key: bytes = public_keys[self.recovery_id].to_string()
        return b'\x04' + public_key

    def _recover_v(self, digest: bytes) -> int:
        if self.public_key is None:
            raise ValueError("Public key is required for recovery ID")

        public_keys = VerifyingKey.from_public_key_recovery_with_digest(
            self.signature, digest, SECP256k1)

        index = 0
        for public_key in public_keys:
            if self.public_key[1:] == public_key.to_string():
                return index
            index += 1

        raise RuntimeError("Recovery ID not found")
