from dataclasses import dataclass, field

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


@dataclass(frozen=True)
class Transcript:
    alice: bytes
    bob: bytes
    profile: bytes

    def encode(self):
        return b"exchange-lab-v2/Alice/Bob/" + self.profile + b"\x00" + self.alice + self.bob


@dataclass(frozen=True)
class Record:
    sequence: int
    ciphertext: bytes


class UnexpectedSequence(ValueError):
    pass


@dataclass
class Endpoint:
    send_cipher: AESGCM
    receive_cipher: AESGCM
    context: bytes
    ordered: bool
    next_send: int = field(default=0, init=False)
    next_receive: int = field(default=0, init=False)

    def send(self, data: bytes) -> Record:
        number = self.next_send.to_bytes(8, "big")
        ciphertext = self.send_cipher.encrypt(b"\x00" * 4 + number, data, self.context + number)
        record = Record(self.next_send, ciphertext)
        self.next_send += 1
        return record

    def receive(self, record: Record) -> bytes:
        number = record.sequence.to_bytes(8, "big")
        plaintext = self.receive_cipher.decrypt(
            b"\x00" * 4 + number, record.ciphertext, self.context + number
        )
        if self.ordered:
            if record.sequence != self.next_receive:
                raise UnexpectedSequence(record.sequence, self.next_receive)
            self.next_receive += 1
        return plaintext


def make_endpoint(private_key: X25519PrivateKey, transcript: Transcript, *, alice: bool) -> Endpoint:
    peer = transcript.bob if alice else transcript.alice
    secret = private_key.exchange(X25519PublicKey.from_public_bytes(peer))
    context = transcript.encode()
    material = HKDF(
        algorithm=hashes.SHA256(), length=64, salt=None, info=context
    ).derive(secret)
    forward = AESGCM(material[:32])
    reverse = AESGCM(material[32:])
    send, receive = (forward, reverse) if alice else (reverse, forward)
    return Endpoint(send, receive, context, transcript.profile == b"strict")
