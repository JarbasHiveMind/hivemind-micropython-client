# API
<!-- agent-hint
covers: options, methods, callbacks, attributes, states and binary types of HiveMindClient
source: hivemind/client.py, hivemind/binary.py, hivemind/crypto.py
generated: no
verify: python3 -c "import ast,sys; t=open('docs/api.md').read(); c=[n for n in ast.parse(open('hivemind/client.py').read()).body if getattr(n,'name','')=='HiveMindClient'][0]; f=[n for n in c.body if hasattr(n,'args')]; names=[a.arg for n in f if n.name=='__init__' for a in n.args.args[1:]]+[n.name for n in f if n.name[0]!='_']; sys.exit(any('\x60'+n not in t for n in names))"
see: examples.md
-->

```python
from hivemind.client import HiveMindClient
```

## Options

The first five options are required.

| Option | Default | Meaning |
| :--- | :--- | :--- |
| `host` | Required | Name or address of the server |
| `port` | Required | Port of the server, usually 5678 |
| `username` | Required | A name for the server log |
| `access_key` | Required | The access key from `add-client` |
| `password` | Required | The password from `add-client`. Only a legacy session uses it |
| `site_id` | `"micropython"` | The place of the device, such as `kitchen` |
| `reconnect_ms` | `5000` | Time before a new attempt after a lost connection. `0` stops new attempts |
| `psk` | `None` | The PSK, as 32 bytes or 64 hexadecimal characters. hivemind-core 5 requires it |
| `noise_static_key` | A random key for each connection | The private key of the device, in the same format. Set it, or the server refuses the second connection |
| `server_noise_key` | `None` | The public X25519 key of the server. When set, the client accepts no other server and uses the shorter handshake |
| `max_protocol_version` | `3` | A value below 3 needs `legacy_hub` |
| `legacy_hub` | `False` | Permits the old password handshake with a server that has no version 3 |
| `preferred_cipher` | `"AES-GCM"` | For a legacy session only. The other value is `"CHACHA20-POLY1305"` |
| `preferred_encoding` | `"JSON-HEX"` | For a legacy session only |

The old handshake has no forward secrecy, and the client prints a warning when you permit it. Do
not set `legacy_hub` for hivemind-core 5.

## Methods

| Method | Result |
| :--- | :--- |
| `connect()` | Connects, then receives messages. Returns when the connection ends |
| `disconnect()` | Closes the connection |
| `send_utterance(text, lang="en-us")` | Sends `recognizer_loop:utterance` |
| `send_bus_message(msg_type, data=None, context=None)` | Sends a bus message. Without a context, the client adds the session and the site |
| `send_binary(bin_type, data)` | Sends binary data |

All methods are coroutines. A send method raises `ConnectionError` or `RuntimeError` when there is
no connection.

## Callbacks

Set these attributes to normal functions. An `async def` function never runs.

| Attribute | Arguments | When |
| :--- | :--- | :--- |
| `on_connected` | None | The connection is ready |
| `on_bus_message` | Name, data, context | A bus message arrived, also inside a broadcast, propagate, escalate, query or cascade message |
| `on_binary` | Binary type, bytes | Binary data arrived |
| `on_state_change` | State | The state changed |

An exception in a callback ends the session without a message
([issue 30](https://github.com/JarbasHiveMind/hivemind-micropython-client/issues/30)). Catch it in
the callback.

## Attributes

| Attribute | Content |
| :--- | :--- |
| `state` | The state, from the table below |
| `server_noise_key` | The public key of the server, after the first connection. Store it and pass it as the option |
| `last_error` | The reason when the client refuses a server without version 3. `None` in all other cases |

## States

| Value | Constant | Meaning |
| :--- | :--- | :--- |
| 0 | `STATE_DISCONNECTED` | No connection |
| 1 | `STATE_CONNECTING` | Waits for the server |
| 2 | `STATE_HELLO_RECEIVED` | Has the first message of the server |
| 3 | `STATE_HANDSHAKE_SENT` | Handshake started |
| 4 | `STATE_KEY_DERIVED` | Session keys made |
| 5 | `STATE_READY` | Messages can go both ways |

## Binary types

Import these from `hivemind.binary`:

| Constant | Meaning on the server |
| :--- | :--- |
| `BIN_RAW_AUDIO` | One block of a continuous microphone stream |
| `BIN_STT_TRANSCRIBE` | A complete recording. The server sends the text back |
| `BIN_STT_HANDLE` | A complete recording. The assistant answers it |
| `BIN_TTS_AUDIO` | Speech audio from the server |
| `BIN_NUMPY_IMAGE`, `BIN_FILE` | Other data |

The audio types need a server with
[hivemind-audio-binary-protocol](https://github.com/JarbasHiveMind/hivemind-audio-binary-protocol).
Plain hivemind-core ignores audio.

## Cryptography

The session uses X25519 and ChaCha20-Poly1305. X25519 is always pure Python. For the cipher, the
client uses the first of these that it finds:

1. A C module with the name `_hivemind_crypto`. It is not in this repository.
2. The `cryptography` package, on CPython.
3. Pure Python.

---
[← Getting started](getting-started.md) · [Home](index.md) · [Examples →](examples.md)
