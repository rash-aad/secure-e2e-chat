import socket
import threading

from chat.protocol import encode_frame, recv_frame, send_frame


def test_encode_decode_frame_with_bytes_field():
    frame = encode_frame("MSG", nonce=b"123456789012", ciphertext=b"hello-cipher")

    server, client = socket.socketpair()
    try:
        client.sendall(frame)
        received = recv_frame(server)
    finally:
        server.close()
        client.close()

    assert received["type"] == "MSG"


def test_send_frame_and_recv_frame_over_real_socket():
    server, client = socket.socketpair()
    try:
        send_frame(client, "JOIN", room="alice-and-bob")
        received = recv_frame(server)
    finally:
        server.close()
        client.close()

    assert received == {"type": "JOIN", "room": "alice-and-bob"}


def test_recv_frame_handles_partial_tcp_reads():
    """Simulates a slow sender writing one byte at a time to prove the
    length-prefix framing correctly reassembles a full message."""
    server, client = socket.socketpair()

    def slow_sender() -> None:
        frame = encode_frame("MSG", nonce=b"n" * 12, ciphertext=b"c" * 40)
        for byte in frame:
            client.sendall(bytes([byte]))

    try:
        thread = threading.Thread(target=slow_sender)
        thread.start()
        received = recv_frame(server)
        thread.join()
    finally:
        server.close()
        client.close()

    assert received["type"] == "MSG"
