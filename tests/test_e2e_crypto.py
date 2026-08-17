import pytest

from chat.e2e_crypto import (
    decrypt_message,
    encrypt_message,
    generate_rsa_keypair,
    generate_session_key,
    load_public_key,
    serialize_public_key,
    unwrap_session_key,
    wrap_session_key,
)


def test_serialize_and_load_public_key_round_trip():
    _, public_key = generate_rsa_keypair()
    pem = serialize_public_key(public_key)
    loaded = load_public_key(pem)
    assert loaded.public_numbers() == public_key.public_numbers()


def test_wrap_unwrap_session_key_round_trip():
    private_key, public_key = generate_rsa_keypair()
    session_key = generate_session_key()
    wrapped = wrap_session_key(session_key, public_key)
    assert unwrap_session_key(wrapped, private_key) == session_key


def test_unwrap_fails_with_wrong_private_key():
    _, public_key = generate_rsa_keypair()
    wrong_private_key, _ = generate_rsa_keypair()
    session_key = generate_session_key()
    wrapped = wrap_session_key(session_key, public_key)
    with pytest.raises(ValueError):
        unwrap_session_key(wrapped, wrong_private_key)


def test_encrypt_decrypt_message_round_trip():
    session_key = generate_session_key()
    nonce, ciphertext = encrypt_message(session_key, "hey, meet at 6pm")
    assert decrypt_message(session_key, nonce, ciphertext) == "hey, meet at 6pm"


def test_decrypt_fails_with_wrong_session_key():
    session_key = generate_session_key()
    wrong_key = generate_session_key()
    nonce, ciphertext = encrypt_message(session_key, "secret plans")
    with pytest.raises(Exception):
        decrypt_message(wrong_key, nonce, ciphertext)


def test_session_keys_are_random():
    assert generate_session_key() != generate_session_key()
