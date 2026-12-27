import pathlib
import sys
import types
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

_saved = {}
sys.modules["keyring"] = types.SimpleNamespace(
    get_password=lambda service, name: _saved.get((service, name)),
    set_password=lambda service, name, value: _saved.__setitem__((service, name), value),
)

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

import crypto_util
import crypto_util_refined_0 as refined


def raw(private_key):
    return private_key.public_key().public_bytes_raw()


class KeyExchangeTests(unittest.TestCase):
    def check_both_sides_agree(self, module):
        alice_identity, alice_ephemeral, bob_identity, bob_signed, bob_one_time = (
            X25519PrivateKey.generate() for _ in range(5)
        )
        sent = module.X3DH.x3DH_sending_session_key(
            alice_identity, alice_ephemeral, raw(bob_identity), raw(bob_signed), raw(bob_one_time)
        )
        received = module.X3DH.x3DH_receiving_session_key(
            bob_identity, bob_signed, bob_one_time, raw(alice_identity), raw(alice_ephemeral)
        )
        self.assertEqual(len(sent), 32)
        self.assertEqual(sent, received)

    def test_crypto_util(self):
        self.check_both_sides_agree(crypto_util)

    def test_crypto_util_refined(self):
        self.check_both_sides_agree(refined)

    def test_forged_signature_is_rejected(self):
        keys = crypto_util.ed25519_key
        private_key = keys.ed25519_private_key_generation()
        public_key = keys.ed25519_public_key_generation(private_key)
        signature = keys.ed25519_private_key_signature(private_key, b"signed prekey")
        keys.ed25519_signature_verification(public_key, signature, b"signed prekey")
        with self.assertRaises(InvalidSignature):
            keys.ed25519_signature_verification(public_key, signature, b"another prekey")

    def test_refined_session_round_trip(self):
        alice, bob = refined.CryptoHandler("alice"), refined.CryptoHandler("bob")
        one_time = X25519PrivateKey.generate()
        alice_session, ephemeral = alice.initiate_session(bob.get_bundle(), raw(one_time))
        bob_session = bob.receive_session(raw(alice.ik_pri), ephemeral, one_time)
        blob, ad = alice_session.encrypt_message("hello 你好")
        self.assertEqual(bob_session.decrypt_message(blob, ad).decode(), "hello 你好")

    def test_long_conversation_keeps_decrypting(self):
        key = bytes(32)
        old_sender, old_receiver = (crypto_util.SecureSession("alice", key) for _ in range(2))
        new_sender, new_receiver = (refined.SecureSession(key) for _ in range(2))
        for number in range(300):
            text = str(number).encode()
            self.assertEqual(old_receiver.unseal_message(*old_sender.seal_message(text)), text)
            self.assertEqual(new_receiver.decrypt_message(*new_sender.encrypt_message(text)), text)


if __name__ == "__main__":
    unittest.main()
