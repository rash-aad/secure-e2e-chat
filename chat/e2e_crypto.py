"""End-to-end crypto layer: RSA-2048 for key exchange, AES-256-GCM for messages.

Handshake:
1. Each peer generates an RSA-2048 keypair and exchanges the *public* key
   with the other peer (via the relay server, which cannot derive anything
   secret from a public key).
2. The initiator generates a random 256-bit AES session key and encrypts
   ("wraps") it with the responder's RSA public key (RSA-OAEP). Only the
   responder's private key can unwrap it.
3. Every chat message from then on is encrypted with that shared AES session
   key using AES-256-GCM (authenticated: tampering is detected on decrypt).

Known limitation: public keys are trusted on first use with no out-of-band
verification (no certificate authority / fingerprint check), so an attacker
who can intercept the very first key exchange could still perform a
man-in-the-middle. This mirrors the classic TOFU (trust-on-first-use) trust
model used by tools like early PGP/SSH — documented here deliberately rather
than silently assumed away.
"""

from __future__ import annotations

import os

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

RSA_KEY_SIZE = 2048
AES_KEY_LEN = 32
NONCE_LEN = 12


def generate_rsa_keypair() -> tuple[rsa.RSAPrivateKey, rsa.RSAPublicKey]:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=RSA_KEY_SIZE)
    return private_key, private_key.public_key()


def serialize_public_key(public_key: rsa.RSAPublicKey) -> bytes:
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def load_public_key(pem_bytes: bytes) -> rsa.RSAPublicKey:
    return serialization.load_pem_public_key(pem_bytes)


def generate_session_key() -> bytes:
    return os.urandom(AES_KEY_LEN)


def wrap_session_key(session_key: bytes, peer_public_key: rsa.RSAPublicKey) -> bytes:
    return peer_public_key.encrypt(
        session_key,
        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
    )


def unwrap_session_key(wrapped: bytes, private_key: rsa.RSAPrivateKey) -> bytes:
    return private_key.decrypt(
        wrapped,
        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
    )


def encrypt_message(session_key: bytes, plaintext: str) -> tuple[bytes, bytes]:
    nonce = os.urandom(NONCE_LEN)
    ciphertext = AESGCM(session_key).encrypt(nonce, plaintext.encode("utf-8"), associated_data=None)
    return nonce, ciphertext


def decrypt_message(session_key: bytes, nonce: bytes, ciphertext: bytes) -> str:
    plaintext = AESGCM(session_key).decrypt(nonce, ciphertext, associated_data=None)
    return plaintext.decode("utf-8")
