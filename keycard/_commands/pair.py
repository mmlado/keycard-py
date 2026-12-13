import hashlib

from ..exceptions import InvalidResponseError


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
