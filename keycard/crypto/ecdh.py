from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PublicFormat,
)


def generate_key_pair() -> tuple[ec.EllipticCurvePrivateKey, bytes]:
    """
    Generates an ephemeral secp256k1 key pair.

    Returns:
        tuple[EllipticCurvePrivateKey, bytes]: The private key and its
            uncompressed public key (65 bytes).
    """
    private_key = ec.generate_private_key(ec.SECP256K1())
    public_key = private_key.public_key().public_bytes(
        Encoding.X962, PublicFormat.UncompressedPoint)
    return private_key, public_key


def uncompressed_public_key(public_key: bytes) -> bytes:
    """
    Encodes a secp256k1 public key as an uncompressed point.

    Takes a 65-byte uncompressed point, a 33-byte compressed point or a
    32-byte x-only key, which is lifted to the point with even Y as in
    BIP-340. Both Y give the same ECDH shared X, so the lift does not
    change a secret computed with the result.

    Args:
        public_key (bytes): The key in one of the three encodings.

    Returns:
        bytes: The 65-byte uncompressed point.

    Raises:
        ValueError: If the length is not 32, 33 or 65 bytes, or the key is
            not a point on the curve.
    """
    encoded = bytes(public_key)
    if len(encoded) == 32:
        encoded = b'\x02' + encoded
    elif len(encoded) not in (33, 65):
        raise ValueError(
            'public_key must be 32 (x-only), 33 (compressed) or 65 '
            '(uncompressed) bytes')
    point = ec.EllipticCurvePublicKey.from_encoded_point(
        ec.SECP256K1(), encoded)
    return point.public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)


def ecdh_shared_secret(
    private_key: ec.EllipticCurvePrivateKey,
    peer_public_key: bytes
) -> bytes:
    """
    Computes the secp256k1 ECDH shared secret.

    Args:
        private_key (EllipticCurvePrivateKey): Our private key.
        peer_public_key (bytes): The peer's encoded public key.

    Returns:
        bytes: The X coordinate of the shared point (32 bytes).

    Raises:
        ValueError: If the peer public key is not a valid point.
    """
    peer = ec.EllipticCurvePublicKey.from_encoded_point(
        ec.SECP256K1(), bytes(peer_public_key))
    return private_key.exchange(ec.ECDH(), peer)
