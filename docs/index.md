# HiveMind client for MicroPython
<!-- agent-hint
covers: entry page of the documentation, page list, protocol features compared with the Python client
source: hivemind/client.py, hivemind/noise.py, hivemind/binary.py
generated: no
verify: for f in $(ls docs/*.md | grep -v index); do grep -q "($(basename $f))" docs/index.md || exit 1; done && grep -q '25519_ChaChaPoly_SHA256' hivemind/noise.py
see: getting-started.md
-->

Connect a Python program to a HiveMind server. The encryption of a protocol version 3 session is in
pure Python.

```mermaid
flowchart LR
    D[Microphone, button, sensor] --> P[Your program]
    P <--> C[HiveMindClient]
    C <-->|"WebSocket, Noise encryption"| H[hivemind-core]
    H <--> O[Agent, such as OpenVoiceOS]
```

With a `client` made as in [getting started](getting-started.md), these lines print each bus message
that arrives:

```python
client.on_bus_message = lambda name, data, context: print(name, data)
await client.connect()
```

## Pages

| Page | Content |
| :--- | :--- |
| [Getting started](getting-started.md) | Make the keys, connect, send text and get an answer |
| [API](api.md) | Options, methods, callbacks and states |
| [Examples](examples.md) | Messages, audio, and the two example programs |
| [Troubleshooting](troubleshooting.md) | Errors, causes and known defects |
| [Testing](integration-testing.md) | The tests, and a check with a real server |

## Where it runs

| Python | State |
| :--- | :--- |
| CPython 3.10 to 3.12 | Tested in CI |
| MicroPython | Does not run on a standard build ([issue 27](https://github.com/JarbasHiveMind/hivemind-micropython-client/issues/27)) |

## Protocol support

The [Python client](https://github.com/JarbasHiveMind/hivemind-websocket-client) has more of the
protocol than this client:

| Feature | This client | Python client |
| :--- | :--- | :--- |
| Protocol version | 3. The older password handshake only with `legacy_hub` | 3. The older handshake with a server that has no version 3 |
| Handshake | Noise `XXpsk2`, or `KKpsk0` when the server key is known | The same |
| Key from the password | No. You make it on a computer | Yes, with argon2id |
| Encryption of a version 3 session | ChaCha20-Poly1305 with SHA-256 | Also AES-256-GCM |
| Bus messages | Yes | Yes |
| Binary messages | Sent and received, without metadata | Yes, with metadata |
| Compressed messages | No | Yes |
| Messages split over several frames | No. The session ends ([issue 31](https://github.com/JarbasHiveMind/hivemind-micropython-client/issues/31)) | Yes |
| `wss://` | No | Yes |
| Broadcast, propagate, escalate, query, cascade | No. The content is lost | Yes |
| Answer to a network map request | No | Yes |
