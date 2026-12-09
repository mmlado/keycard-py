import hashlib

from ..crypto.generate_pairing_token import generate_pairing_token
from ..exceptions import InvalidResponseError


def secret(shared_secret: str | bytes) -> bytes:
    '''
    Returns the 32-byte pairing secret.

    Args:
        shared_secret: A 32-byte secret or a passphrase convertible to one.

    Raises:
        ValueError: If the shared secret is not 32 bytes.
    '''
    if isinstance(shared_secret, str):
        shared_secret = generate_pairing_token(shared_secret)

    if len(shared_secret) != 32:
        raise ValueError('Shared secret must be 32 bytes')

    return shared_secret


def answer(secret: bytes, client_challenge: bytes, reply: bytes) -> bytes:
    '''
    Checks the card's reply to the first PAIR step and returns the client
    cryptogram for the second.

    Args:
        secret: The 32-byte pairing secret.
        client_challenge: The challenge sent in the first step.
        reply: The card cryptogram followed by the card challenge.

    Raises:
        InvalidResponseError: If the reply is not 64 bytes or the card
            cryptogram does not match the secret.
    '''
    if len(reply) != 64:
        raise InvalidResponseError('Unexpected response length')

    card_cryptogram = reply[:32]
    card_challenge = reply[32:]

    expected = hashlib.sha256(secret + client_challenge).digest()

    if card_cryptogram != expected:
        raise InvalidResponseError('Card cryptogram mismatch')

    return hashlib.sha256(secret + card_challenge).digest()


def pairing(secret: bytes, reply: bytes) -> tuple[int, bytes]:
    '''
    Returns the pairing index and key from the card's reply to the second
    PAIR step.

    Args:
        secret: The 32-byte pairing secret.
        reply: The pairing index followed by the 32-byte salt.

    Raises:
        InvalidResponseError: If the reply is not 33 bytes.
    '''
    if len(reply) != 33:
        raise InvalidResponseError('Unexpected response length')

    return reply[0], hashlib.sha256(secret + reply[1:]).digest()
