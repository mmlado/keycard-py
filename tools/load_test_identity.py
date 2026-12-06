"""
Provision a development Keycard with an Identity Certificate signed by the
Test CA, equivalent to `keycard-cli load-ident --test`.

Usage: python tools/load_test_identity.py [--reader INDEX]
"""
import argparse
import sys

from keycard.constants import TEST_CA_PUBLIC_KEY
from keycard.ident_applet import IdentApplet, create_identity
from keycard.parsing.certificate import IdentityCertificate
from keycard.transport import Transport

TEST_CA_PRIVATE_KEY = bytes.fromhex(
    'a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2')


def main() -> int:
    parser = argparse.ArgumentParser(
        description=__doc__.strip().split('\n')[0])
    parser.add_argument('--reader', type=int, default=0)
    args = parser.parse_args()

    transport = Transport()
    transport.connect(args.reader)
    applet = IdentApplet(transport)

    if applet.select() is not None:
        print('Card already has an Identity Certificate; the applet '
              'refuses to replace it.')
        return 1

    certificate, private_key = create_identity(TEST_CA_PRIVATE_KEY)
    applet.store(certificate, private_key)

    stored = applet.select() or b''
    ca_public_key = (
        IdentityCertificate.parse(stored).ca_public_key
        if stored == certificate else None)
    if ca_public_key != TEST_CA_PUBLIC_KEY:
        print(f'Verification failed, card returned: {stored.hex()}')
        return 1

    print(f'Identity Key:   {stored[:33].hex()}')
    print(f'Keycard CA:     {ca_public_key.hex()}')
    print(f'Certificate:    {stored.hex()}')
    return 0


if __name__ == '__main__':
    sys.exit(main())
