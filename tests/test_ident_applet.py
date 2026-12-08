import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PublicFormat,
)
from ecdsa import SECP256k1

from keycard.apdu import APDUResponse
from keycard.exceptions import APDUError
from keycard.ident_applet import IdentApplet, create_identity
from keycard.parsing.certificate import (
    IdentityCertificate,
    compress_public_key,
)

CA_PRIVATE_KEY = (12345).to_bytes(32, 'big')
CA_PUBLIC_KEY = compress_public_key(bytes.fromhex(
    '04f01d6b9018ab421dd410404cb869072065522bf85734008f105cf385a023a80f'
    '0eba29d0f0c5408ed681984dc525982abefccd9f7ff01dd26da4999cf3f6a295'))
SELECT = bytes.fromhex('00A4040009A00000080400010401')


class IdentCard:
    """A stand-in for a card with the Ident applet."""

    def __init__(self, certificate=b''):
        self.certificate = certificate
        self.apdus = []

    def connect(self) -> None:
        pass

    def disconnect(self) -> None:
        pass

    def send_apdu(self, apdu):
        self.apdus.append(apdu)
        if apdu == SELECT:
            return APDUResponse(self.certificate, 0x9000)
        if apdu[:4] == bytes.fromhex('80E20000') and not self.certificate:
            self.certificate = apdu[5:103]
            return APDUResponse(b'', 0x9000)
        return APDUResponse(b'', 0x6985)


def test_create_identity():
    certificate, private_key = create_identity(CA_PRIVATE_KEY)

    parsed = IdentityCertificate.parse(certificate)
    assert parsed.ca_public_key == CA_PUBLIC_KEY
    parsed.check_trust([CA_PUBLIC_KEY])
    identity = ec.derive_private_key(
        int.from_bytes(private_key, 'big'), ec.SECP256K1())
    assert parsed.identity_public_key == identity.public_key().public_bytes(
        Encoding.X962, PublicFormat.CompressedPoint)
    assert int.from_bytes(parsed.signature[32:], 'big') <= SECP256k1.order // 2
    assert create_identity(CA_PRIVATE_KEY)[1] != private_key


def test_select_returns_the_certificate():
    certificate, _ = create_identity(CA_PRIVATE_KEY)
    card = IdentCard(certificate)

    assert IdentApplet(card).select() == certificate
    assert card.apdus == [SELECT]


def test_select_tells_that_there_is_no_certificate():
    card = IdentCard()

    assert IdentApplet(card).select() is None
    assert card.apdus == [SELECT]


def test_select_without_the_applet():
    card = IdentCard()
    card.send_apdu = lambda apdu: APDUResponse(b'', 0x6A82)

    with pytest.raises(APDUError) as error:
        IdentApplet(card).select()

    assert error.value.sw == 0x6A82


def test_store_sends_the_certificate_and_the_key():
    certificate, private_key = create_identity(CA_PRIVATE_KEY)
    card = IdentCard()

    IdentApplet(card).store(certificate, private_key)

    assert card.apdus == [
        bytes.fromhex('80E2000082') + certificate + private_key]
    assert len(certificate) == 98 and len(private_key) == 32


def test_store_on_a_card_that_has_a_certificate():
    certificate, private_key = create_identity(CA_PRIVATE_KEY)
    card = IdentCard(certificate)

    with pytest.raises(APDUError) as error:
        IdentApplet(card).store(certificate, private_key)

    assert error.value.sw == 0x6985


@pytest.mark.parametrize('certificate_length,key_length', [
    (97, 32), (99, 32), (98, 31), (98, 33), (0, 32), (98, 0),
])
def test_store_refuses_wrong_lengths(certificate_length, key_length):
    certificate, private_key = create_identity(CA_PRIVATE_KEY)
    card = IdentCard()

    with pytest.raises(ValueError, match='98 bytes'):
        IdentApplet(card).store(
            (certificate + b'\x00')[:certificate_length],
            (private_key + b'\x00')[:key_length])

    assert card.apdus == []


@pytest.mark.parametrize('private_key', [
    create_identity(CA_PRIVATE_KEY)[1],
    bytes(32),
    b'\xFF' * 32,
], ids=['other-identity', 'zero', 'above-order'])
def test_store_refuses_a_key_that_is_not_the_certificate_s(private_key):
    certificate, _ = create_identity(CA_PRIVATE_KEY)
    card = IdentCard()

    with pytest.raises(ValueError):
        IdentApplet(card).store(certificate, private_key)

    assert card.apdus == []
