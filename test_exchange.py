import unittest
from dataclasses import replace
from unittest.mock import Mock

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from exchange import PROFILES, SCENARIOS, experiment, open_session
from protocol import UnexpectedSequence


class ExchangeTests(unittest.TestCase):
    def setUp(self):
        self.identities = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
        self.alice, self.bob = open_session("strict", *self.identities)

    def test_experiment_matrix(self):
        verified = "Сеанс отклонён при проверке подписи"
        ordered = "Запись отклонена при проверке номера"
        tag = "Запись отклонена при проверке тега"
        expected = {
            "normal": ["Боб прочитал «Встреча в 15:00»"] * 3,
            "foreign_key": ["Алиса приняла чужой ключ как ключ Боба", verified, verified],
            "old_signature": ["Неприменимо: в профиле нет подписи", verified, verified],
            "changed_message": ["Боб отклонил сообщение при проверке тега"] * 3,
            "duplicate": ["Боб повторно принял сообщение"] * 2 + [ordered],
            "out_of_order": ["Боб принял сообщение вне очереди"] * 2 + [ordered],
            "other_session": [tag] * 3,
            "wrong_direction": [tag] * 3,
        }
        self.assertEqual(set(SCENARIOS), set(expected))
        for column, profile in enumerate(("basic", "signed", "strict")):
            for scenario, outcomes in expected.items():
                with self.subTest(profile=profile, scenario=scenario):
                    self.assertEqual(experiment(profile, scenario), outcomes[column])
        self.assertEqual(set(PROFILES), {"basic", "signed", "strict"})

    def test_each_role_uses_the_trusted_verification_key(self):
        for index in (0, 1):
            with self.subTest(role=index):
                identities = list(self.identities)
                signer = Mock(wraps=identities[index])
                signer.sign.side_effect = Ed25519PrivateKey.generate().sign
                identities[index] = signer
                with self.assertRaises(InvalidSignature):
                    open_session("signed", *identities)

    def test_recover_after_gap_and_duplicate(self):
        first = self.alice.send(b"first")
        second = self.alice.send(b"second")
        with self.assertRaises(UnexpectedSequence):
            self.bob.receive(second)
        self.assertEqual(self.bob.receive(first), b"first")
        with self.assertRaises(UnexpectedSequence):
            self.bob.receive(first)
        self.assertEqual(self.bob.receive(second), b"second")

    def test_invalid_header_and_tag_preserve_state(self):
        valid = self.alice.send(b"text")
        for invalid in (replace(valid, sequence=1), replace(valid, ciphertext=bytes(16))):
            with self.assertRaises(InvalidTag):
                self.bob.receive(invalid)
        self.assertEqual(self.bob.receive(valid), b"text")

    def test_direction_counters_are_independent(self):
        for number, message in enumerate((b"", b"text", bytes(range(256)))):
            forward = self.alice.send(message)
            reverse = self.bob.send(message)
            self.assertEqual((forward.sequence, reverse.sequence), (number, number))
            with self.assertRaises(InvalidTag):
                self.alice.receive(forward)
            self.assertEqual(self.bob.receive(forward), message)
            self.assertEqual(self.alice.receive(reverse), message)

    def test_counter_exhaustion_does_not_wrap(self):
        self.alice.next_send = 2**64 - 1
        self.assertEqual(self.alice.send(b"last").sequence, 2**64 - 1)
        with self.assertRaises(OverflowError):
            self.alice.send(b"overflow")


if __name__ == "__main__":
    unittest.main()
