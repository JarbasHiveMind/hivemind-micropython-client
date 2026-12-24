# Examples
<!-- agent-hint
covers: bus messages, audio in and out, the server key, the two example programs and their limits
source: hivemind/client.py, hivemind/binary.py, examples/
generated: no
verify: for f in examples/*.py; do grep -q "$f" docs/examples.md || exit 1; done && ! grep -q psk examples/*.py && for k in I2S_SCK:26 I2S_WS:25 I2S_SD:33; do grep -q "${k%:*} = ${k#*:}" examples/mic_satellite.py || exit 1; done
see: troubleshooting.md
-->

This page shows how to send messages and audio, and what the two example programs do. Each part
uses the `client` from [getting started](getting-started.md).

## Send any bus message

```python
await client.send_bus_message("my.skill:event", {"param": "value"})
```

The server must allow the message type for this client. Use the Node ID number that `add-client`
prints:

```bash
hivemind-core allow-msg my.skill:event 7
```

## Prepare the server for audio

The two audio parts need a server with
[hivemind-audio-binary-protocol](https://github.com/JarbasHiveMind/hivemind-audio-binary-protocol):

```bash
. ~/hivemind-server/bin/activate
uv pip install --prerelease=allow hivemind-audio-binary-protocol
```

Set this key in `~/.config/hivemind-core/server.json`, then start the server again. The first start
of the server writes the file with `"module": null` in this key, so change the existing key and do
not add a second one:

```json
"binary_protocol": {"module": "hivemind-audio-binary-protocol-plugin"}
```

The plugin also needs speech plugins. Its README shows the settings.

## Send a microphone stream

Send blocks of 16 kHz, 16-bit mono samples while the connection is ready:

```python
from hivemind.binary import BIN_RAW_AUDIO
from hivemind.client import STATE_READY


async def stream(microphone):
    while client.state == STATE_READY:
        await client.send_binary(BIN_RAW_AUDIO, await microphone.read(1024))
```

`microphone` is your own object. The server detects the wake word in the stream.

## Get speech audio

Ask for the sound of a sentence with `speak:synth`. The server sends back the audio file that its
speech plugin makes, in the format of that plugin. This program saves it. The name `answer.wav` is
correct when the plugin makes WAV audio:

```python
from hivemind.binary import BIN_TTS_AUDIO


def on_binary(bin_type, data):
    if bin_type == BIN_TTS_AUDIO:
        open("answer.wav", "wb").write(data)


client.on_binary = on_binary
await client.send_bus_message("speak:synth", {"utterance": "hello", "lang": "en-US"})
```

The server must allow `speak:synth` for this client:

```bash
hivemind-core allow-msg speak:synth 7
```

The server splits a message larger than 65000 bytes into several frames. This client cannot join
them, and the session ends
([issue 31](https://github.com/JarbasHiveMind/hivemind-micropython-client/issues/31)). At 16 kHz,
16-bit mono, that is about two seconds of sound.

The metadata of the audio message contains the sentence. The server compresses the metadata when
that makes the message smaller, or when the metadata is larger than 255 bytes. When the metadata is
larger than 255 bytes also after compression, the server sends no audio.

This client cannot read compressed metadata. For such a message in one frame, it prints
`dropping malformed binary frame` and does not call `on_binary`. Ask for short sentences.

## Accept only your server

After the first version 3 handshake, `client.server_noise_key` has the public key of the server. Print it
and store it:

```python
print(client.server_noise_key.hex())
```

Pass the text as `server_noise_key` the next time. The client then refuses a server with another
key in a version 3 session. A legacy session, which needs `legacy_hub`, does not check the key.

## Example programs

| File | What it does |
| :--- | :--- |
| `examples/text_satellite.py` | Connects and sends "hello world". Also starts on CPython |
| `examples/mic_satellite.py` | Sends the sound of an I2S microphone. Needs MicroPython |

The two programs do not work without changes
([issue 29](https://github.com/JarbasHiveMind/hivemind-micropython-client/issues/29)):

1. Pass `psk` and `noise_static_key` to `HiveMindClient`.
2. Change `on_ready` to a normal function that starts a task.
3. In `mic_satellite.py`, use `BIN_RAW_AUDIO` for the stream.

`mic_satellite.py` also meets the MicroPython limit of
[issue 27](https://github.com/JarbasHiveMind/hivemind-micropython-client/issues/27). It expects an
INMP441 microphone:

| Microphone pin | GPIO |
| :--- | :--- |
| Clock | 26 |
| Word select | 25 |
| Data | 33 |

---
[← API](api.md) · [Home](index.md) · [Troubleshooting →](troubleshooting.md)
