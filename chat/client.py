"""E2E chat client: handshakes a session key through the blind relay, then
sends/receives AES-256-GCM encrypted chat messages.
"""

from __future__ import annotations

import argparse
import socket
import threading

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
from chat.protocol import decode_b64_field, encode_frame, recv_frame, send_frame


def connect(host: str, port: int, room: str) -> socket.socket:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.connect((host, port))
    sock.sendall(encode_frame("JOIN", room=room))
    return sock


def perform_handshake(sock: socket.socket) -> bytes:
    """Runs the RSA key exchange over `sock` and returns the shared AES session key."""
    role_frame = recv_frame(sock)
    is_initiator = role_frame["role"] == "initiator"

    private_key, public_key = generate_rsa_keypair()
    send_frame(sock, "PUBKEY", key=serialize_public_key(public_key))

    peer_frame = recv_frame(sock)
    peer_public_key = load_public_key(decode_b64_field(peer_frame, "key"))

    if is_initiator:
        session_key = generate_session_key()
        wrapped = wrap_session_key(session_key, peer_public_key)
        send_frame(sock, "WRAPPED_KEY", key=wrapped)
        return session_key

    wrapped_frame = recv_frame(sock)
    wrapped = decode_b64_field(wrapped_frame, "key")
    return unwrap_session_key(wrapped, private_key)


def send_chat_message(sock: socket.socket, session_key: bytes, text: str) -> None:
    nonce, ciphertext = encrypt_message(session_key, text)
    send_frame(sock, "MSG", nonce=nonce, ciphertext=ciphertext)


def receive_chat_message(sock: socket.socket, session_key: bytes) -> str:
    frame = recv_frame(sock)
    nonce = decode_b64_field(frame, "nonce")
    ciphertext = decode_b64_field(frame, "ciphertext")
    return decrypt_message(session_key, nonce, ciphertext)


def _reader_loop(sock: socket.socket, session_key: bytes) -> None:
    while True:
        try:
            text = receive_chat_message(sock, session_key)
        except (ConnectionError, OSError, ValueError):
            print("\n[connection closed]")
            return
        print(f"\nthem: {text}\nyou: ", end="", flush=True)


def run_cli(host: str, port: int, room: str) -> None:
    sock = connect(host, port, room)
    print(f"Joined room '{room}', performing key exchange...")
    session_key = perform_handshake(sock)
    print("Session established (AES-256-GCM). Type a message and press Enter. /quit to exit.\n")

    threading.Thread(target=_reader_loop, args=(sock, session_key), daemon=True).start()

    try:
        while True:
            text = input("you: ")
            if text.strip() == "/quit":
                break
            send_chat_message(sock, session_key, text)
    except (EOFError, KeyboardInterrupt):
        pass
    finally:
        sock.close()


def main() -> None:
    parser = argparse.ArgumentParser(description="End-to-end encrypted chat client.")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=9009)
    parser.add_argument("--room", required=True, help="Room name both peers must agree on out-of-band")
    args = parser.parse_args()
    run_cli(args.host, args.port, args.room)


if __name__ == "__main__":
    main()
