# API
<!-- agent-hint
covers: options, methods, callbacks, attributes, states and binary types of HiveMindClient
source: hivemind/client.py, hivemind/binary.py, hivemind/crypto.py, hivemind/noise.py
generated: no
verify: python3 -c "import ast,sys; t=open('docs/api.md').read(); c=[n for n in ast.parse(open('hivemind/client.py').read()).body if getattr(n,'name','')=='HiveMindClient'][0]; f=[n for n in c.body if hasattr(n,'args')]; names=[a.arg for n in f if n.name=='__init__' for a in n.args.args[1:]]+[n.name for n in f if n.name[0]!='_']; sys.exit(any('\x60'+n not in t for n in names))"
see: examples.md
-->

This page lists what `HiveMindClient` accepts, does and reports.

```python
from hivemind.client import HiveMindClient
```

## Options

The first five options are required.

| Option | Default | Meaning |
| :--- | :--- | :--- |
| `host` | Required | Name or address of the server |
| `port` | Required | Port of the server. The hivemind-core default is 5678 |
| `username` | Required | A name for the server log |
| `access_key` | Required | The access key from `add-client` |
| `password` | Required | The password from `add-client`. Only a legacy session uses it |
| `site_id` | `"micropython"` | The place of the device, such as `kitchen` |
| `reconnect_ms` | `5000` | Time before a new attempt after a lost connection. `0` stops new attempts |
| `psk` | `None` | The PSK, as 32 bytes or 64 hexadecimal characters. hivemind-core 5 requires it |
| `noise_static_key` | A random key for each connection | The private key of the device, in the same format. Set it, or the server refuses the second connection |
| `server_noise_key` | `None` | The public X25519 key of the server. When set, the client accepts no other server in a version 3 session, and uses the shorter version 3 handshake if the server offers it. A legacy session does not check the key |
| `max_protocol_version` | `3` | A value below 3 needs `legacy_hub` |
| `legacy_hub` | `False` | Permits the old password handshake. The client then uses it when you pass no `psk`, when `max_protocol_version` is below 3, or when the server offers no version 3 handshake that the client has |
| `preferred_cipher` | `"AES-GCM"` | For a legacy session only. The other value is `"CHACHA20-POLY1305"` |
| `preferred_encoding` | `"JSON-HEX"` | The text encoding of a legacy session |

The old handshake has no forward secrecy, and the client prints a warning when you permit it. Do
not set `legacy_hub` for hivemind-core 5.

## Methods

| Method | Result |
| :--- | :--- |
| `connect()` | Connects, then receives messages. Returns when the connection ends |
| `disconnect()` | Closes the connection. The client connects again after `reconnect_ms`, so set `client.reconnect_ms = 0` before the call to stay disconnected. The call does not cancel a new attempt that already waits after a lost connection |
| `send_utterance(text, lang="en-us")` | Sends `recognizer_loop:utterance` |
| `send_bus_message(msg_type, data=None, context=None)` | Sends a bus message. Without a context, the client adds the session and the site |
| `send_binary(bin_type, data)` | Sends binary data |

All methods are coroutines. Send only in the state `STATE_READY`. Before the first session, and
after `disconnect()` until a new session is ready, a send method raises an error.

During a new attempt after a lost connection, a send method can use the old session and raise no
error. The server cannot read that message.

## Callbacks

Set these attributes to normal functions. An `async def` function never runs.

| Attribute | Arguments | When |
| :--- | :--- | :--- |
| `on_connected` | None | The connection is ready |
| `on_bus_message` | Name, data, context | A bus message arrived |
| `on_binary` | Binary type, bytes | Binary data arrived |
| `on_state_change` | State | The state changed |

The client does not read a broadcast, propagate, escalate, query or cascade message. For such a
message, `on_bus_message` gets an empty name, empty data and an empty context.

An exception in a callback ends the session without a message
([issue 30](https://github.com/JarbasHiveMind/hivemind-micropython-client/issues/30)). Catch it in
the callback.

When the server refuses a message type, `on_bus_message` gets `hive.policy.denied`.

## Attributes

| Attribute | Content |
| :--- | :--- |
| `state` | The state, from the table below |
| `server_noise_key` | The public key of the server, after the first version 3 handshake. Store it and pass it as the option |
| `last_error` | The reason when the client refuses the legacy handshake. `None` in all other cases |

## States

Import these from `hivemind.client`:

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
| `BIN_UNDEFINED`, `BIN_NUMPY_IMAGE`, `BIN_FILE` | Other data |

The audio types need a server with
[hivemind-audio-binary-protocol](https://github.com/JarbasHiveMind/hivemind-audio-binary-protocol).
Plain hivemind-core ignores audio.

## Cryptography

A version 3 session uses X25519, ChaCha20-Poly1305 and SHA-256. X25519 and ChaCha20-Poly1305 are
always pure Python. SHA-256 comes from the Python standard library.

For the cipher of a legacy session, the client uses the first of these that it finds:

1. A C module with the name `_hivemind_crypto`. It is not in this repository.
2. The `cryptography` package, on CPython.
3. Pure Python.

On CPython, a legacy session with AES-GCM needs the `cryptography` package.

---
[← Getting started](getting-started.md) · [Home](index.md) · [Examples →](examples.md)
