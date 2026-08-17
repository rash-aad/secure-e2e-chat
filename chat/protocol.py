"""Length-prefixed JSON framing over a TCP socket.

TCP is a byte stream with no built-in message boundaries, so every frame is
sent as a 4-byte big-endian length prefix followed by that many bytes of
UTF-8 JSON. This lets the relay server forward opaque frames without caring
about their contents, and lets clients reliably parse one logical message at
a time even if the OS coalesces or splits the underlying TCP segments.
"""

from __future__ import annotations

import base64
import json
import socket
import struct

LENGTH_PREFIX = struct.Struct(">I")


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _unb64(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"))


def encode_frame(msg_type: str, **fields: str | bytes) -> bytes:
    payload = {"type": msg_type}
    for key, value in fields.items():
        payload[key] = _b64(value) if isinstance(value, bytes) else value
    body = json.dumps(payload).encode("utf-8")
    return LENGTH_PREFIX.pack(len(body)) + body


def recv_exact(sock: socket.socket, n: int) -> bytes:
    chunks = []
    remaining = n
    while remaining > 0:
        chunk = sock.recv(remaining)
        if not chunk:
            raise ConnectionError("Socket closed while reading a frame.")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def recv_frame(sock: socket.socket) -> dict:
    (length,) = LENGTH_PREFIX.unpack(recv_exact(sock, LENGTH_PREFIX.size))
    body = recv_exact(sock, length)
    return json.loads(body.decode("utf-8"))


def decode_b64_field(payload: dict, field: str) -> bytes:
    return _unb64(payload[field])


def send_frame(sock: socket.socket, msg_type: str, **fields: str | bytes) -> None:
    sock.sendall(encode_frame(msg_type, **fields))
