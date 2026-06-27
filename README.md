# SecureChannel

SecureChannel is a from-scratch Python implementation for the ENCS4320 Applied Cryptography final project.

## Team Members

* Mahdi Abu Hmod - 1232703
* Monther Alhaj - 1230196

## Project Description

This project implements a secure communication application in Python. A client and a server establish a shared secret using X25519, authenticate the handshake using a pre-shared key (PSK) and HMAC-SHA-256, derive independent session keys using HKDF, and then exchange encrypted and authenticated messages using ChaCha20-Poly1305 AEAD.

## Implemented Core Features

* SHA-256
* HMAC-SHA-256
* HKDF extract and expand
* ChaCha20 stream cipher
* Poly1305 MAC
* ChaCha20-Poly1305 AEAD with AAD
* X25519 key exchange
* PSK-authenticated handshake
* HKDF key schedule with independent directional keys
* Sequence-number based nonce construction
* Replay and reordering rejection
* Tampering detection
* TCP length-prefixed framing
* CLI client/server secure chat

## Implemented Bonus Features

* File Transfer with chunked AEAD
* GUI demo for encryption, decryption, and tamper detection

The file transfer bonus splits a file into chunks. Each chunk is sent as a SecureChannel message with `MSG_TYPE_FILE_CHUNK`. The SecureChannel record header is authenticated as AAD, and the chunk payload is encrypted and authenticated using ChaCha20-Poly1305. If a chunk is modified, decryption fails.

## Test Result

Final test result:

```text
17 passed, 5 skipped
```

The remaining skipped tests are optional placeholders that were not selected for implementation, such as Ed25519 and ML-KEM hybrid key exchange.

## Install Requirements

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

## Run Tests

```bash
python -m pytest -q
```

## Run Chat Demo

Terminal 1:

```bash
python run_server.py --host 127.0.0.1 --port 4320 --psk "change-me-strong-psk"
```

Terminal 2:

```bash
python run_client.py --host 127.0.0.1 --port 4320 --psk "change-me-strong-psk"
```


## Run GUI Demo

```bash
PYTHONPATH=src python run_gui.py
```

## Security Note

Do not commit real long-term PSKs, private keys, or secret material. The PSK used in the commands above is only an example for local testing.
