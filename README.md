# SecureChannel

SecureChannel is a Python project we built for the Applied Cryptography course (ENCS4320) at Birzeit University. The goal was to understand how cryptographic algorithms work together to protect communication between a client and a server.

## Team

- Mahdi Abu Hmod
- Monther Alhaj

## How it works

The client and server establish a shared secret using X25519. They authenticate the handshake using a pre-shared key (PSK) and HMAC-SHA-256, derive separate session keys for each direction using HKDF, and exchange encrypted and authenticated messages using ChaCha20-Poly1305.

## Features

- SHA-256 and HMAC-SHA-256
- HKDF (extract and expand)
- ChaCha20 stream cipher and Poly1305 MAC
- ChaCha20-Poly1305 authenticated encryption (AEAD) with associated data (AAD)
- X25519 key exchange and PSK-authenticated handshake
- Independent directional session keys
- Sequence-number-based nonces
- Replay and reordering rejection
- Tampering detection
- TCP length-prefixed message framing
- Command-line client/server chat

### Bonus features

- Encrypted file transfer using chunked AEAD
- GUI demo for encryption, decryption, and tampering detection

For file transfer, the application splits a file into chunks. Each chunk is sent as a `MSG_TYPE_FILE_CHUNK` message. The record header is authenticated as AAD, and the chunk payload is encrypted and authenticated using ChaCha20-Poly1305. If a chunk is modified, authentication fails.

## Getting started

Clone the repository and run these commands from the project directory:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

### Run the chat demo

Start the server in one terminal:

```bash
python run_server.py --host 127.0.0.1 --port 4320 --psk "change-me-strong-psk"
```

Start the client in another terminal:

```bash
python run_client.py --host 127.0.0.1 --port 4320 --psk "change-me-strong-psk"
```

### Run the GUI demo

```bash
PYTHONPATH=src python run_gui.py
```

### Run the tests

```bash
python -m pytest -q
```

The final test result recorded for the coursework was:

```text
17 passed, 5 skipped
```

The skipped tests cover optional features that were not selected for implementation, such as Ed25519 and ML-KEM hybrid key exchange.

## Project report

[Read the original project report (PDF)](report_for_crypto_project.pdf).

## Security note

This is an educational implementation of cryptographic algorithms and a communication protocol, not an audited or production-ready security system. The PSK in the example commands is for local testing only. Never commit real pre-shared keys, private keys, or other secret material.
