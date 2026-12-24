# AGENTS.md for hivemind-micropython-client

A client in pure Python that connects a small device to
[hivemind-core](https://github.com/JarbasHiveMind/HiveMind-core) over the HiveMind protocol. One
source runs on CPython and is written for MicroPython.

## Map

| Path | Content |
| :--- | :--- |
| `hivemind/client.py` | `HiveMindClient`: connection, handshake, callbacks |
| `hivemind/noise.py` | Noise for protocol version 3, and X25519 |
| `hivemind/crypto.py` | Ciphers, hashes, and the encodings of legacy sessions |
| `hivemind/binary.py` | The binary message format |
| `hivemind/version.py` | The version. `package.json` repeats it |
| `package.json` | The file list for `mip`. Each file of `hivemind/` must be in it. `version.py` is not ([issue 26](https://github.com/JarbasHiveMind/hivemind-micropython-client/issues/26)) |
| `examples/` | Two programs |
| `test/` | All tests. `docs/integration-testing.md` explains them |
| `docs/` | The documentation. Start at `docs/index.md` |

## Setup and tests

```bash
uv venv && uv pip install --prerelease=allow -r test-requirements.txt
PYTHONPATH=. .venv/bin/python -m pytest test
```

There is no `pyproject.toml`. The package is not on PyPI.

## Rules of this code

- The Noise handshake is mandatory. The legacy handshake runs only when the program sets
  `legacy_hub`. Without `legacy_hub`, never start it, whatever the server advertises.
- The PSK is made on a computer. Never add argon2id to the device code.
- `noise_static_key` identifies the device, and `server_noise_key` identifies the server. Never
  replace or drop a key that the program passed.
- A refused credential must fail at once and not start a new attempt. The client does not do this
  for a wrong access key
  ([issue 30](https://github.com/JarbasHiveMind/hivemind-micropython-client/issues/30)).
- Device code must import only what MicroPython has. The imports of `typing` break this rule
  ([issue 27](https://github.com/JarbasHiveMind/hivemind-micropython-client/issues/27)). The tests
  can use other packages.
- The bytes on the wire must match `hivemind-bus-client` and `poorman_handshake`. Treat a failure
  in `test_conformance.py` or `test_noise_integration.py` as a defect of the wire format.
- Memory is small on a device. Do not copy or buffer data without a need.
- Never put a real password, PSK or static key in source, tests or a log.

## Rules for changes

- Branch from `dev` and open a draft pull request against `dev`. Never push to `dev` or `master`.
- Use conventional commits. `feat:` is only for a feature that a user sees.
- Each pull request, issue and comment that an agent writes starts with a line that names the model
  and says that no human reviewed the text.
- Dependencies for tests go in `test-requirements.txt` with a minimum version. Use no lockfile and
  no git URL, and add no GPL or AGPL dependency.
- A regression test fails before the fix and passes after it.
- Documentation is timeless and has no notes about the change. Run each command before you document
  it, and say when something did not run on a device.
