# Troubleshooting
<!-- agent-hint
covers: errors of the client and the server log, their cause, known defects
source: hivemind/client.py, package.json
generated: no
verify: for t in 'legacy_hub is not set' 'psk must be exactly 32 bytes'; do grep -q "$t" docs/troubleshooting.md && grep -q "$t" hivemind/client.py || exit 1; done && ! grep -q version.py package.json
see: integration-testing.md
-->

This page lists the failures of a connection and their causes. The client hides most errors, so
read the log of hivemind-core too.

## Errors of the client

| What you see | Cause | What to do |
| :--- | :--- | :--- |
| `legacy_hub is not set; refusing to fall back` | You passed no `psk`, or the server offers no version 3 handshake that the client has | Pass `psk`. If you passed it, update the server to hivemind-core 5 |
| `psk must be exactly 32 bytes` | The PSK has the wrong length | Copy the 64 hexadecimal characters that `derive-psk` prints |
| An import error that names `hivemind.version` | The package from `mip` has no `version.py` ([issue 26](https://github.com/JarbasHiveMind/hivemind-micropython-client/issues/26)) | Copy the whole `hivemind` folder. On a standard MicroPython build the import stops before this file: see [On a device](#on-a-device) |
| `coroutine ... was never awaited` | A callback is an `async def` function ([issue 28](https://github.com/JarbasHiveMind/hivemind-micropython-client/issues/28)) | Use a normal function that starts a task |
| `ConnectionRefusedError` | No server at this address and port | Check `host` and `port` |
| The state goes from 3 to 0 | `psk` or `server_noise_key` is wrong. With a known server key, `noise_static_key` can be the cause too | Make the PSK again for this server. Always pass the same `noise_static_key` |
| The state goes from 1 to 0. A program that stays alive sees the same change at each new attempt | The access key is wrong | Check `access_key` |
| No answer to a question | The server does not allow the message type, or it has no agent | Run `hivemind-core allow-msg`, and check the agent |
| The session ends after a message arrives | A callback error, or a split message ([issue 31](https://github.com/JarbasHiveMind/hivemind-micropython-client/issues/31)) | Catch errors in the callback. Keep messages small |

## Log of the server

| Text | Cause | What to do |
| :--- | :--- | :--- |
| `invalid api key` | Wrong access key | Check `access_key` |
| `handshake failure: InvalidTag` | The client has the key of the server, from `server_noise_key` or from the first connection of the same program. Then `psk` or `server_noise_key` is wrong, or `noise_static_key` is wrong or not set | Check the three keys |
| `contradicts the pinned key` | The device has another key than before | Pass `noise_static_key`, then run `hivemind-core reset-noise-pin` with the Node ID number of the client |
| `too many failed handshakes` | Too many wrong attempts, for example with a wrong `psk` | Correct the keys, then wait |
| `acl_disallowed_type` | The server does not allow this message type | Run `hivemind-core allow-msg` |
| `bad authorization` | The user name and access key give a `+` in Base64 ([issue 32](https://github.com/JarbasHiveMind/hivemind-micropython-client/issues/32)) | Use a user name with letters and digits only |
| `Ignoring received binary audio input` or `Ignoring received binary STT input` | The server uses no audio plugin | Install one and name it in `server.json`: see [Prepare the server for audio](examples.md#prepare-the-server-for-audio) |

Without `server_noise_key`, the client finds a wrong `psk` before the server does. The log then
shows no `handshake failure` line for it.

## The client does not connect again

`connect()` returns when the connection ends, and the new attempt runs in a task. The program must
stay alive for it. When one new attempt cannot reach the server, the client stops
([issue 30](https://github.com/JarbasHiveMind/hivemind-micropython-client/issues/30)). For a program
that must stay connected, set `reconnect_ms=0` and write the loop:

```python
async def stay_connected():
    while True:
        try:
            await client.connect()
        except Exception as error:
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
