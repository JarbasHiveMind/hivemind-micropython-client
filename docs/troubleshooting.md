# Troubleshooting
<!-- agent-hint
covers: errors of the client and the server log, their cause, known defects
source: hivemind/client.py, package.json
generated: no
verify: for t in 'legacy_hub is not set' 'psk must be exactly 32 bytes'; do grep -q "$t" docs/troubleshooting.md && grep -q "$t" hivemind/client.py || exit 1; done && ! grep -q version.py package.json
see: integration-testing.md
-->

The client hides most errors, so read the log of hivemind-core first. It names the reason for each
refusal.

## Errors of the client

| What you see | Cause | What to do |
| :--- | :--- | :--- |
| `hub cannot complete the mandatory Noise handshake and legacy_hub is not set` | You passed no `psk`, or the server has no protocol version 3 | Pass `psk` |
| `psk must be exactly 32 bytes` | The PSK has the wrong length | Copy only the last line that `derive-psk` prints |
| `No module named 'hivemind.version'` | The package from `mip` is not complete ([issue 26](https://github.com/JarbasHiveMind/hivemind-micropython-client/issues/26)) | Copy the whole `hivemind` folder |
| `coroutine ... was never awaited` | `on_connected` is an `async def` function ([issue 28](https://github.com/JarbasHiveMind/hivemind-micropython-client/issues/28)) | Use a normal function that starts a task |
| `ConnectionRefusedError` | No server at this address and port | Check `host` and `port` |
| The state goes from 3 to 0 and the program ends | The PSK is wrong | Make it again with the password and the public key of this server |
| The state goes from 1 to 0 again and again | The access key is wrong | Check `access_key` |
| The session ends after a message arrives | An error in a callback, or a message larger than 65518 bytes | Catch errors in the callback. Keep messages small |

## Log of the server

| Text | Cause | What to do |
| :--- | :--- | :--- |
| `invalid api key` | Wrong access key | Check `access_key` |
| `handshake failure: InvalidTag` | Wrong PSK or wrong server key | Check `psk` and `server_noise_key` |
| `contradicts the pinned key` | The device has another key than before | Pass `noise_static_key`, then run `hivemind-core reset-noise-pin` with the Node ID number of the client |
| `acl_disallowed_type` | The server does not allow this message type | Run `hivemind-core allow-msg` |
| `bad authorization` | The user name and access key give a `+` in Base64 ([issue 32](https://github.com/JarbasHiveMind/hivemind-micropython-client/issues/32)) | Use a user name with letters and digits only |
| `Ignoring received binary audio input` | The server has no audio plugin | Install hivemind-audio-binary-protocol |

## The client does not connect again

`connect()` returns when the connection ends, and the new attempt runs in a task. The program must
stay alive for it. When one new attempt fails, the client stops
([issue 30](https://github.com/JarbasHiveMind/hivemind-micropython-client/issues/30)). For a program
that must stay connected, set `reconnect_ms=0` and write the loop:

```python
async def stay_connected():
    while True:
        try:
            await client.connect()
        except OSError as error:
            print("No server:", error)
        await asyncio.sleep(5)
```

A wrong key gives the same loop, so check the credentials first.

## On a device

The client does not run on a standard MicroPython build. It calls `uwebsocket.connect` and
`asyncio.ensure_future`, and it imports `typing`. MicroPython has none of them
([issue 27](https://github.com/JarbasHiveMind/hivemind-micropython-client/issues/27)). For an ESP32,
see [hivemind-esp32-client](https://github.com/JarbasHiveMind/hivemind-esp32-client).

---
[← Examples](examples.md) · [Home](index.md) · [Testing →](integration-testing.md)
