# Secure Instant Messaging with End-to-End Encryption

COMP3334 group project (Group 22, PolyU). A Python prototype of a chat system where the server is designed to only store and forward encrypted messages.

**Status:** course prototype, not for real conversations. The key exchange and message encryption work and have tests, but the command-line client is still a mock-up and does not use them or the server yet.

## What is here

| File | What it does |
|---|---|
| `server.py` | Flask API: accounts with password and one-time code, login tokens, friend requests, blocking, and an offline message queue |
| `crypto_util_refined_0.py` | X3DH key exchange, signed prekeys, ChaCha20-Poly1305 messages and replay checks. The identity key is kept in the system keyring |
| `crypto_util.py` | The earlier version of the same crypto helpers |
| `local_store.py` | SQLite storage for the client |
| `client_core.py` | Client networking and background polling, with placeholder encryption |
| `client.py` | Command-line interface, with mocked server calls |
| `tests/` | Tests for the key exchange, signatures and message sessions |

## How two users get a shared key

1. Bob publishes an identity key, a signed prekey and one-time prekeys.
2. Alice checks the signature on the signed prekey, makes a temporary key and combines four X25519 exchanges into one 32-byte key.
3. Bob does the same four exchanges from his side and gets the same key.
4. Each message is encrypted with ChaCha20-Poly1305. A message counter is authenticated with it, so an old message sent again is refused.

## Run it

```
pip install -r requirements.txt
python server.py
```

The server listens on `http://127.0.0.1:5000`. In another terminal, `python client.py` opens the mock client (type `help` for the commands).

Set `JWT_SECRET` to keep logins valid after a restart. `DATABASE_URL` and `JWT_EXPIRY_SECONDS` are optional.

## Test it

```
python -m unittest discover tests
```

## Known gaps

- `client.py` and `client_core.py` do not use the crypto modules yet, and `client_core.py` calls some routes that `server.py` does not have.
- The server has no route for uploading prekeys, so `/get_bundle` has nothing to return.
- `client.py` saves its identity key unencrypted in `id_ed25519`.
- One key is used for a whole session. There is no key ratchet.
- The development server uses plain HTTP. Real use would need TLS.
