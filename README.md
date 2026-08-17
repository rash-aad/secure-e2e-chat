# secure-e2e-chat

An end-to-end encrypted chat app built to demonstrate hybrid cryptography
(RSA key exchange + AES bulk encryption) and a genuinely blind relay
server — one that physically cannot read the messages it forwards, because
it never holds a private key.

## How it works

```
 Alice                          Relay Server                      Bob
   |--- JOIN "room-42" --------------->|
   |                                   |<--- JOIN "room-42" ---------------|
   |<-- ROLE: initiator ---------------|--- ROLE: responder -------------->|
   |--- PUBKEY (RSA-2048, Alice) ----->|--- (opaque relay) --------------->|
   |<-- (opaque relay) ----------------|<--- PUBKEY (RSA-2048, Bob) -------|
   |  [generates random AES-256 session key]
   |--- WRAPPED_KEY (RSA-OAEP w/ Bob's pubkey) --------(relay)------------>|
   |                                   |     [Bob unwraps with his own RSA private key]
   |=== MSG (AES-256-GCM, nonce+ciphertext) ===(opaque relay)============>|
   |<==========================================(opaque relay)=== MSG ====|
```

1. Both peers generate an RSA-2048 keypair locally and swap **public** keys
   through the server.
2. The initiator generates a random AES-256 session key and encrypts
   ("wraps") it with the responder's RSA public key. Only the responder's
   private key — which never leaves their machine — can unwrap it.
3. Every message after that is AES-256-GCM encrypted with the shared session
   key. The relay server forwards length-prefixed frames byte-for-byte
   without parsing or decrypting them — verified directly in
   `tests/test_integration.py`, which spins up a real server and two real
   client sockets over localhost.

## Known limitation (by design, documented not hidden)

Public keys are trusted on first use with no certificate authority or
out-of-band fingerprint verification (classic TOFU trust model, same as
early PGP/SSH). An attacker who can intercept the very first key exchange
could still perform a man-in-the-middle. A production system would add
fingerprint verification or a PKI; this project's focus is the encryption
mechanics and the blind-relay architecture.

## Installation

```bash
git clone https://github.com/rash-aad/secure-e2e-chat.git
cd secure-e2e-chat
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
```

## Usage

Terminal 1 — start the relay server:

```bash
python -m chat.server
```

Terminal 2 — Alice:

```bash
python -m chat.client --room demo-room
```

Terminal 3 — Bob:

```bash
python -m chat.client --room demo-room
```

Both clients must use the same `--room` name (agreed out-of-band, e.g. over
a phone call) to be paired by the relay. Type a message and press Enter;
`/quit` to leave.

## Testing

```bash
python -m pytest tests/ -v
```

11 tests: RSA wrap/unwrap and AES encrypt/decrypt round-trips, wrong-key
rejection, the length-prefix framing protocol (including a simulated
byte-at-a-time slow sender to prove partial-TCP-read handling), and a
full-stack integration test that runs a real relay server plus two real
client sockets and asserts both sides derive the identical session key and
can exchange messages in both directions.

## Tech stack

Python 3.12 · `socket` · `threading` · [`cryptography`](https://cryptography.io/)
(RSA-OAEP, AES-GCM) · `pytest`
