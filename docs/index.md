# HiveMind client for MicroPython
<!-- agent-hint
covers: entry page of the documentation, page list, protocol features compared with the Python client
source: hivemind/client.py, hivemind/noise.py, hivemind/binary.py
generated: no
verify: for f in $(ls docs/*.md | grep -v index); do grep -q "($(basename $f))" docs/index.md || exit 1; done && grep -q '25519_ChaChaPoly_SHA256' hivemind/noise.py
see: getting-started.md
-->

Talk to a HiveMind server from a small device, with the encryption in pure Python.

```mermaid
flowchart LR
    D[Microphone, button, sensor] --> P[Your program]
    P <--> C[HiveMindClient]
    C <-->|"WebSocket, Noise encryption"| H[hivemind-core]
    H <--> O[OpenVoiceOS]
```

```python
client.on_bus_message = lambda name, data, context: print(name, data)
await client.connect()
```

[Getting started](getting-started.md) has the full program.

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

The [Python client](https://github.com/JarbasHiveMind/hivemind-websocket-client) has the full
protocol. This client is behind it:

| Feature | This client | Python client |
| :--- | :--- | :--- |
| Protocol version | 3. Version 1 only with `legacy_hub` | 3. Version 1 only on request |
| Handshake | Noise `XXpsk2`, or `KKpsk0` when the server key is known | The same |
| Key from the password | No. You make it on a computer | Yes, with argon2id |
| Encryption | ChaCha20-Poly1305 with SHA-256 | Also AES-256-GCM and BLAKE2s |
| Bus messages | Yes | Yes |
| Binary messages | Sent and received, without metadata | Yes, with metadata |
| Compressed messages | No | Yes |
| Messages larger than 65518 bytes | No. The session ends ([issue 31](https://github.com/JarbasHiveMind/hivemind-micropython-client/issues/31)) | Yes |
| `wss://` | No | Yes |
| Escalate, propagate, query | Received only | Yes |
| Answer to a network map request | Yes | Yes |
