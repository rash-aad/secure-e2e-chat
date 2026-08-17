"""Full-stack integration test: real relay server + two real client sockets
over localhost, proving the complete handshake and message exchange work
end-to-end (not just the crypto/protocol units in isolation).
"""

import socket
import threading
import time

import pytest

from chat.client import connect, perform_handshake, receive_chat_message, send_chat_message
from chat.server import serve


@pytest.fixture(scope="module")
def relay_server():
    port = 9109
    thread = threading.Thread(target=serve, args=("127.0.0.1", port), daemon=True)
    thread.start()
    time.sleep(0.2)
    yield port


def test_two_clients_exchange_encrypted_messages(relay_server):
    port = relay_server
    room = "test-room-1"

    alice = connect("127.0.0.1", port, room)
    bob = connect("127.0.0.1", port, room)

    session_keys: dict[str, bytes] = {}

    def handshake(name: str, sock: socket.socket) -> None:
        session_keys[name] = perform_handshake(sock)

    t_alice = threading.Thread(target=handshake, args=("alice", alice))
    t_bob = threading.Thread(target=handshake, args=("bob", bob))
    t_alice.start()
    t_bob.start()
    t_alice.join(timeout=5)
    t_bob.join(timeout=5)

    assert session_keys["alice"] == session_keys["bob"]  # both derived the same shared secret

    send_chat_message(alice, session_keys["alice"], "hey bob, it's alice")
    received = receive_chat_message(bob, session_keys["bob"])
    assert received == "hey bob, it's alice"

    send_chat_message(bob, session_keys["bob"], "hey alice, got it")
    received = receive_chat_message(alice, session_keys["alice"])
    assert received == "hey alice, got it"

    alice.close()
    bob.close()


def test_different_rooms_stay_isolated(relay_server):
    port = relay_server

    room_a_client1 = connect("127.0.0.1", port, "room-a")
    room_b_client1 = connect("127.0.0.1", port, "room-b")

    # Neither should have received a ROLE frame yet since each room only has one client.
    room_a_client1.settimeout(0.3)
    room_b_client1.settimeout(0.3)
    with pytest.raises(socket.timeout):
        room_a_client1.recv(1)
    with pytest.raises(socket.timeout):
        room_b_client1.recv(1)

    room_a_client1.close()
    room_b_client1.close()
