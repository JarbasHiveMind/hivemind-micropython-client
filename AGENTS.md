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
| `package.json` | The file list for `mip`. Each file of `hivemind/` must be in it |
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
  `legacy_hub`. Never choose it from what the server advertises.
- The PSK is made on a computer. Never add argon2id to the device code.
- `noise_static_key` identifies the device, and `server_noise_key` identifies the server. Never
  replace or drop a key that the program passed.
- A refused credential must fail at once and not start a new attempt. The code does not do this:
  see issue 30.
- The device code imports only what MicroPython has. The tests can use other packages.
- The bytes on the wire must match `hivemind-bus-client`. Treat a failure in `test_conformance.py`
  or `test_noise_integration.py` as a defect of the wire format.
- Memory is small on a device. Do not copy or buffer data without a need.
- Never put a password, a PSK or a static key in source, tests or a log.

## Rules for changes

- Branch from `dev` and open a draft pull request against `dev`. Never push to `dev` or `master`,
  and never merge a release pull request.
- Use conventional commits. `feat:` is only for a feature that a user sees.
- Each pull request, issue and comment that an agent writes starts with a line that names the model
  and says that no human reviewed the text.
- Dependencies for tests go in `test-requirements.txt` with a minimum version. Use no lockfile and
  no git URL, and add no GPL or AGPL dependency.
- A regression test fails before the fix and passes after it.
- Documentation is timeless and has no notes about the change. Run each command before you document
  it, and say when something did not run on a device.
