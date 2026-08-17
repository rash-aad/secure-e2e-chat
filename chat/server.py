"""Blind relay server: pairs two clients per room and forwards raw frames
between them without ever parsing message content. It only reads the first
frame from each client (the room name) to pair sockets; every frame after
that — public keys, wrapped session keys, encrypted messages — is forwarded
as opaque bytes. The server never holds a private key and cannot decrypt
anything that flows through it.
"""

from __future__ import annotations

import argparse
import socket
import struct
import threading

from chat.protocol import LENGTH_PREFIX, recv_exact, recv_frame, send_frame

_rooms_lock = threading.Lock()
_waiting_rooms: dict[str, socket.socket] = {}


def _relay(src: socket.socket, dst: socket.socket) -> None:
    try:
        while True:
            (length,) = LENGTH_PREFIX.unpack(recv_exact(src, LENGTH_PREFIX.size))
            body = recv_exact(src, length)
            dst.sendall(LENGTH_PREFIX.pack(length) + body)
    except (ConnectionError, OSError, struct.error):
        pass
    finally:
        try:
            dst.close()
        except OSError:
            pass


def handle_client(conn: socket.socket) -> None:
    try:
        join = recv_frame(conn)  # {"type": "JOIN", "room": "<name>"}
        room = join["room"]
    except (ConnectionError, KeyError, ValueError):
        conn.close()
        return

    with _rooms_lock:
        peer = _waiting_rooms.pop(room, None)
        if peer is None:
            _waiting_rooms[room] = conn
            paired = False
        else:
            paired = True

    if not paired:
        # Wait quietly: the second client's thread will send this socket's ROLE
        # frame and start the relay threads once it arrives and pairs up.
        return

    send_frame(peer, "ROLE", role="initiator")
    send_frame(conn, "ROLE", role="responder")

    t1 = threading.Thread(target=_relay, args=(conn, peer), daemon=True)
    t2 = threading.Thread(target=_relay, args=(peer, conn), daemon=True)
    t1.start()
    t2.start()
    t1.join()
    t2.join()


def serve(host: str = "127.0.0.1", port: int = 9009) -> None:
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((host, port))
    server.listen(8)
    print(f"[relay] listening on {host}:{port} (blind relay — cannot read message contents)")
    try:
        while True:
            conn, addr = server.accept()
            threading.Thread(target=handle_client, args=(conn,), daemon=True).start()
    except KeyboardInterrupt:
        pass
    finally:
        server.close()


def main() -> None:
    parser = argparse.ArgumentParser(description="Blind E2E-chat relay server.")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=9009)
    args = parser.parse_args()
    serve(args.host, args.port)


if __name__ == "__main__":
    main()
