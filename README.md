# HiveMind client for MicroPython
<!-- agent-hint
covers: what the client does, its state, a short example, where each topic is documented
source: hivemind/client.py, package.json
generated: no
verify: for f in getting-started api examples troubleshooting integration-testing; do grep -q "docs/$f.md" README.md && test -f "docs/$f.md" || exit 1; done
see: docs/index.md
-->

A small [HiveMind](https://github.com/JarbasHiveMind/HiveMind-core) client in pure Python. It gives
a device an encrypted connection to an [OpenVoiceOS](https://openvoiceos.org) assistant, and it
needs no package for its cryptography.

> **Experimental.** The client works with hivemind-core 5 on CPython. It does not run on a standard
> MicroPython build, and no run on a device is known. See
> [issue 26](https://github.com/JarbasHiveMind/hivemind-micropython-client/issues/26) and
> [issue 27](https://github.com/JarbasHiveMind/hivemind-micropython-client/issues/27).

## Try it on a computer

You need Python 3.10 or later and [uv](https://docs.astral.sh/uv/):

```bash
git clone https://github.com/JarbasHiveMind/hivemind-micropython-client
cd hivemind-micropython-client
uv venv
uv pip install websockets cryptography
```

```python
client = HiveMindClient(host="server-address", port=5678, username="esp32",
                        access_key="ACCESS_KEY", password="PASSWORD", psk="PSK")
await client.connect()
```

[Getting started](docs/getting-started.md) shows how to make the keys, and a full program.

## Documentation

| Page | Content |
| :--- | :--- |
| [Getting started](docs/getting-started.md) | Make the keys, connect, send text and get an answer |
| [API](docs/api.md) | Options, methods, callbacks and states |
| [Examples](docs/examples.md) | Messages, audio, and the two example programs |
| [Troubleshooting](docs/troubleshooting.md) | Errors, causes and known defects |
| [Testing](docs/integration-testing.md) | The tests, and a check with a real server |

## Related projects

- [hivemind-esp32-client](https://github.com/JarbasHiveMind/hivemind-esp32-client): a client in C
  for ESP-IDF.
- [hivemind-websocket-client](https://github.com/JarbasHiveMind/hivemind-websocket-client): the
  Python client, which has the full protocol. Use it on a computer or a Raspberry Pi.

## License

Apache 2.0. See [LICENSE](LICENSE).
