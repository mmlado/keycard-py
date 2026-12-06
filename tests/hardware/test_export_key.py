import pytest

from keycard.constants import DerivationOption, LoadKeyType
from keycard.secure_channel import SecureChannelVersion

pytestmark = [pytest.mark.card, pytest.mark.destructive]

SEED = bytes(range(64))


def test_export_key_from_the_current_key(verified_keycard):
    keycard = verified_keycard
    keycard.load_key(LoadKeyType.BIP39_SEED, bip39_seed=SEED)

    if keycard.secure_channel_version == SecureChannelVersion.V2:
        with pytest.raises(ValueError):
            keycard.export_key(DerivationOption.DERIVE, True, './0')
        return

    def public_key(path):
        return keycard.export_key(
            DerivationOption.DERIVE, True, path).public_key

    keycard.derive_key("m/1'")

    assert public_key('./0') == public_key("m/1'/0")
    assert public_key('./0') != public_key('m/0')
