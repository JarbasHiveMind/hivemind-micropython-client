# Testing
<!-- agent-hint
covers: the tests on CPython, what each file checks, a check with a real server, what no test covers
source: test/, test-requirements.txt, .github/workflows/
generated: no
verify: for f in test/test_*.py; do grep -q "$(basename $f)" docs/integration-testing.md || exit 1; done && test -f test-requirements.txt
see: index.md
-->

This page shows how to run the tests and what to check with a real server.

## Run the tests

You need [uv](https://docs.astral.sh/uv/).

```bash
uv venv
uv pip install --prerelease=allow -r test-requirements.txt
PYTHONPATH=. .venv/bin/python -m pytest test
```

The tests run on CPython and need no server and no device.

| File | What it tests |
| :--- | :--- |
| `test_noise.py` | The version 3 handshake and messages against fixed values |
| `test_noise_integration.py` | The client against the Noise code of `poorman_handshake`, which the server uses |
| `test_core5_shake.py` | The answer of the client to the handshake parameters of hivemind-core 5 |
| `test_crypto.py` | The ciphers, the encodings and the legacy key |
| `test_conformance.py` | The same output as `hivemind-bus-client`, for the legacy session and the binary format |
| `test_binary.py` | The binary message format |
| `test_integration.py` | A legacy session with a simulated connection |
| `test_examples.py` | The reply types that the text satellite example prints |

`test/gen_noise_fixtures.py` prints the fixed values. `noise_fixtures.json` holds that output.

CI also compiles each file of `hivemind/` and `examples/` with CPython. That check does not use
MicroPython.

## Check with a real server

No test in this repository opens a network connection. After a change to `client.py`, run the
program from [getting started](getting-started.md) against a hivemind-core and check that:

1. An utterance arrives and its answer comes back.
2. The second connection works with the same `noise_static_key`.
3. The connection works with the stored `server_noise_key`, and fails with another one.
4. A wrong access key and a wrong PSK are refused.
5. Binary audio arrives. Plain hivemind-core logs `Ignoring received binary audio input` for
   `BIN_RAW_AUDIO`, and `Ignoring received binary STT input` for `BIN_STT_TRANSCRIBE` and
   `BIN_STT_HANDLE`.

[hivemind-test-harness](https://github.com/JarbasHiveMind/hivemind-test-harness) runs this client
on CPython against the hivemind-core protocol code, in one process, over a local WebSocket. It does
not use the WebSocket transport of a real server.

## What no test covers

No test runs on MicroPython or on a device. The branches for `_MICROPYTHON` in the code have no
test.

---
[← Troubleshooting](troubleshooting.md) · [Home](index.md)
