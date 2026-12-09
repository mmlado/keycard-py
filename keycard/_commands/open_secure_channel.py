from typing import TYPE_CHECKING

from os import urandom

from .. import constants
from ..crypto.ecdh import ecdh_shared_secret, generate_key_pair
from ..exceptions import (
    InvalidResponseError,
    InvalidStateError,
    NotSelectedError,
)
from ..parsing.certificate import IdentityCertificate
from .._preconditions import Need, check, requires
from ..secure_channel import (
    SecureChannel,
    SecureChannelV1,
    SecureChannelV2,
    SecureChannelVersion,
    channel_version,
)
from ..secure_channel.v2 import transcript_digest

if TYPE_CHECKING:
    from ..keycard import KeyCard

CHALLENGE_SIZE = 32
PUBLIC_KEY_SIZE = 65
SALT_SIZE = 32
IV_SIZE = 16


@requires(Need.SELECTED)
def open_secure_channel(card: 'KeyCard') -> SecureChannel:
    '''
    Opens a secure channel with the selected card, using the channel version
    its applet supports.

    Secure Channel V1 (3.x) uses the card's pairing and runs MUTUALLY
    AUTHENTICATE. Secure Channel V2 (4.x) first checks the card's Identity
    Certificate against the trusted Keycard CAs.

    Args:
        card (KeyCard): The card.

    Returns:
        SecureChannel: The open channel.

    Raises:
        NotSelectedError: If the card is not selected, or a Secure Channel
            V1 card reported no public key.
        InvalidStateError: If a V1 card has no pairing or is not initialized.
        UntrustedCardError: If a V2 card is not trusted.
        InvalidResponseError: If the handshake does not verify.
        APDUError: If the card returns a failure status word.
    '''
    if channel_version(card.state.version) == SecureChannelVersion.V2:
        return _open_v2(card)
    return _open_v1(card)


def _open_v1(card: 'KeyCard') -> SecureChannelV1:
    check(card.state, Need.INITIALIZED)
    pairing = card.state.pairing
    if pairing is None:
        raise InvalidStateError(
            'Secure Channel V1 needs a pairing: call pair() or set pairing')
    card_public_key = card.state.card_public_key
    if not card_public_key:
        raise NotSelectedError('Card not selected or missing public key')

    ephemeral_key, ephemeral_public_key = generate_key_pair()
    response = card.send_apdu(
        ins=constants.INS_OPEN_SECURE_CHANNEL,
        p1=pairing.slot,
        data=ephemeral_public_key
    )
    if len(response) != SALT_SIZE + IV_SIZE:
        raise InvalidResponseError(
            'OPEN SECURE CHANNEL response is not 48 bytes')
    shared_secret = ecdh_shared_secret(ephemeral_key, card_public_key)
    channel = SecureChannelV1.from_handshake(
        shared_secret, pairing.key,
        response[:SALT_SIZE], response[SALT_SIZE:])

    # The channel is not in the card's state yet, so send through it here.
    challenge_response = channel.unwrap(card.send_raw_apdu(channel.wrap(
        constants.INS_MUTUALLY_AUTHENTICATE, 0x00, 0x00,
        urandom(CHALLENGE_SIZE))))
    if len(challenge_response) != CHALLENGE_SIZE:
        raise InvalidResponseError(
            'Response to MUTUALLY AUTHENTICATE is not 32 bytes')
    return channel


def _open_v2(card: 'KeyCard') -> SecureChannelV2:
    identity_certificate = card.state.identity_certificate
    if identity_certificate is None:
        raise InvalidResponseError(
            'Card did not report an Identity Certificate')
    certificate = IdentityCertificate.parse(identity_certificate)
    certificate.check_trust(card.ca_public_keys, card.trusted_identity_keys)

    salt = urandom(SALT_SIZE)
    ephemeral_key, client_public_key = generate_key_pair()
    response = card.send_apdu(
        ins=constants.INS_OPEN_SECURE_CHANNEL,
        data=salt + client_public_key
    )
    if len(response) <= PUBLIC_KEY_SIZE:
        raise InvalidResponseError('OPEN SECURE CHANNEL response too short')
    card_public_key = response[:PUBLIC_KEY_SIZE]

    certificate.verify(
        transcript_digest(salt, client_public_key, card_public_key),
        response[PUBLIC_KEY_SIZE:]
    )
    return SecureChannelV2.from_handshake(
        salt, ecdh_shared_secret(ephemeral_key, card_public_key))
