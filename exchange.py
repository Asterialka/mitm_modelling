import argparse
import csv
import sys
from collections import Counter
from dataclasses import replace

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from protocol import Transcript, UnexpectedSequence, make_endpoint


PROFILES = {
    "basic": "Без аутентификации",
    "signed": "С взаимной аутентификацией",
    "strict": "С взаимной аутентификацией и контролем порядка",
}
SCENARIOS = {
    "normal": "Штатный обмен",
    "foreign_key": "Чужой сеансовый ключ",
    "old_signature": "Подпись из предыдущего сеанса",
    "changed_message": "Изменён один бит шифротекста",
    "duplicate": "Повтор уже принятой записи",
    "out_of_order": "Запись № 1 до записи № 0",
    "other_session": "Запись из другого сеанса",
    "wrong_direction": "Исходящая запись на входе отправителя",
}
MESSAGE = "Встреча в 15:00".encode()


def ephemeral_public():
    return X25519PrivateKey.generate().public_key().public_bytes_raw()


def open_session(profile, alice_identity, bob_identity, *, scenario="normal"):
    previous_signature = None
    if scenario == "old_signature":
        previous = Transcript(ephemeral_public(), ephemeral_public(), profile.encode("ascii"))
        previous_signature = bob_identity.sign(previous.encode())
    alice_key = X25519PrivateKey.generate()
    bob_key = X25519PrivateKey.generate()
    transcript = Transcript(
        alice_key.public_key().public_bytes_raw(),
        bob_key.public_key().public_bytes_raw(),
        profile.encode("ascii"),
    )
    alice_view = transcript
    if scenario == "foreign_key":
        alice_view = replace(transcript, bob=ephemeral_public())

    if profile != "basic":
        bob_signature = previous_signature or bob_identity.sign(transcript.encode())
        alice_signature = alice_identity.sign(alice_view.encode())
        bob_identity.public_key().verify(bob_signature, alice_view.encode())
        alice_identity.public_key().verify(alice_signature, transcript.encode())

    return (
        make_endpoint(alice_key, alice_view, alice=True),
        make_endpoint(bob_key, transcript, alice=False),
    )


def experiment(profile, scenario):
    if profile not in PROFILES or scenario not in SCENARIOS:
        raise ValueError("Неизвестный профиль или сценарий")
    if profile == "basic" and scenario == "old_signature":
        return "Неприменимо: в профиле нет подписи"

    identities = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    try:
        alice, bob = open_session(profile, *identities, scenario=scenario)
    except InvalidSignature:
        return "Сеанс отклонён при проверке подписи"

    if scenario == "foreign_key":
        return "Алиса приняла чужой ключ как ключ Боба"
    if scenario == "old_signature":
        return "Сеанс принят со старой подписью"

    record = alice.send(MESSAGE)
    recipient = bob
    if scenario == "changed_message":
        data = record.ciphertext
        record = replace(record, ciphertext=bytes([data[0] ^ 1]) + data[1:])
    elif scenario == "duplicate":
        bob.receive(record)
    elif scenario == "out_of_order":
        record = alice.send("Второе сообщение".encode())
    elif scenario == "other_session":
        _, recipient = open_session(profile, *identities)
    elif scenario == "wrong_direction":
        recipient = alice

    try:
        received = recipient.receive(record)
    except InvalidTag:
        if recipient is bob:
            return "Боб отклонил сообщение при проверке тега"
        return "Запись отклонена при проверке тега"
    except UnexpectedSequence:
        return "Запись отклонена при проверке номера"

    if scenario == "duplicate":
        return "Боб повторно принял сообщение"
    if scenario == "out_of_order":
        return "Боб принял сообщение вне очереди"
    if scenario != "normal":
        return "Контрольная запись принята"
    reply = bob.send("Получено".encode())
    if alice.receive(reply) != "Получено".encode():
        raise RuntimeError("Алиса получила неверное подтверждение")
    return f"Боб прочитал «{received.decode()}»"


def run_trial(authenticate, scenario):
    """Входная точка первоначальной модели с двумя режимами."""
    return experiment("signed" if authenticate else "basic", scenario)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runs", type=int, default=1, help="число повторов на ячейку")
    parser.add_argument("--profile", choices=PROFILES, help="выбрать один профиль")
    parser.add_argument("--scenario", choices=SCENARIOS, help="выбрать один опыт")
    parser.add_argument("--format", choices=("text", "csv"), default="text")
    args = parser.parse_args()
    if args.runs < 1:
        parser.error("--runs должен быть положительным")

    writer = csv.writer(sys.stdout) if args.format == "csv" else None
    if writer:
        writer.writerow(("profile", "scenario", "outcome", "count", "runs"))
    for profile in ([args.profile] if args.profile else PROFILES):
        if not writer:
            print(PROFILES[profile])
        for scenario in ([args.scenario] if args.scenario else SCENARIOS):
            outcomes = Counter(experiment(profile, scenario) for _ in range(args.runs))
            for outcome, count in outcomes.items():
                if writer:
                    writer.writerow((profile, scenario, outcome, count, args.runs))
                else:
                    print(f"  {SCENARIOS[scenario]} | {outcome} | {count}/{args.runs}")


if __name__ == "__main__":
    main()
