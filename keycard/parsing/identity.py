from ..exceptions import InvalidResponseError
from .certificate import IdentityCertificate
from .tlv import Template


def parse(challenge: bytes, data: bytes) -> bytes:
    """
    Parses an IDENTIFY CARD response and verifies the card's signature over
    the challenge.

    Args:
        challenge (bytes): The 32-byte challenge sent to the card.
        data (bytes): The response data.

    Returns:
        bytes: The compressed public key of the Keycard CA that signed the
            card's Identity Certificate.

    Raises:
        InvalidResponseError: If the response is malformed or the signature
            does not verify.
    """
    template = Template(data).template(0xA0)
    certificate = IdentityCertificate.parse(template.require(0x8A))
    signature = template.require(0x30)
    if len(signature) > 0x7F:
        raise InvalidResponseError(
            'Identity signature is longer than an ECDSA signature')

    certificate.verify(
        challenge, b'\x30' + bytes([len(signature)]) + signature)
    return certificate.ca_public_key
