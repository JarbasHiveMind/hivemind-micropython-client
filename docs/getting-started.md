# Getting started
<!-- agent-hint
covers: access key on the server, the PSK and the device key, a full program with its output
source: hivemind/client.py; hivemind-core add-client and derive-psk
generated: no
verify: for f in psk noise_static_key on_bus_message on_connected send_utterance; do grep -q "$f" docs/getting-started.md && grep -q "$f" hivemind/client.py || exit 1; done
see: api.md
-->

At the end of this page a program sends text to your assistant and prints the answer.

You need a computer with Python 3.10 or later, and a server that runs
[hivemind-core](https://github.com/JarbasHiveMind/HiveMind-core).

## 1. Install

```bash
git clone https://github.com/JarbasHiveMind/hivemind-micropython-client
cd hivemind-micropython-client
uv venv
uv pip install websockets cryptography
```

On CPython, `websockets` is required. `cryptography` makes the encryption faster and is optional.

`mpremote mip install github:JarbasHiveMind/hivemind-micropython-client` copies the files to a
device. The import then fails, because the package has no `version.py`
([issue 26](https://github.com/JarbasHiveMind/hivemind-micropython-client/issues/26)).

## 2. Make an access key

Do this on the server:

```bash
hivemind-core add-client --name esp32 --allow recognizer_loop:utterance
```

The command prints an access key and a password. Without `--allow`, the server refuses every bus
message of the client.

## 3. Make the device keys

The server and the client prove to each other that they know the password. Other clients make a key
from the password with argon2id. A microcontroller cannot do that, so you make the key on the
server:

```bash
hivemind-core derive-psk --password "the password from step 2" \
  --node-id "$(jq -r .public_key ~/.config/hivemind/hivemind-core/_identity.json)"
```

The last line is the pre-shared key (PSK): 64 hexadecimal characters. The node ID is the public key
of the server, not the number that `add-client` prints. The PSK is valid for this server and this
password only.

The device also needs its own key, which stays the same for each connection:

```bash
python3 -c "import secrets; print(secrets.token_hex(32))"
```

hivemind-core remembers the first key of each client and refuses another one. Keep both keys
secret, as you do with the password.

## 4. Send text

Save this as `ask.py` in the repository folder:

```python
import asyncio
from hivemind.client import HiveMindClient

client = HiveMindClient(
    host="server-address",
    port=5678,
    username="esp32",
    access_key="ACCESS_KEY",
    password="PASSWORD",
    site_id="kitchen",
    psk="THE_PSK_FROM_STEP_3",
    noise_static_key="THE_DEVICE_KEY_FROM_STEP_3",
)


def on_message(name, data, context):
    if name in ("speak", "ovos.utterance.speak"):
        print("Answer:", data["utterance"])


def on_connected():
    print("Connected")
    asyncio.create_task(client.send_utterance("what time is it"))


client.on_bus_message = on_message
client.on_connected = on_connected
asyncio.run(client.connect())
```

```bash
.venv/bin/python ask.py
```

```text
Connected
Answer: You said: what time is it
```

This answer comes from a test assistant that repeats the text. Yours answers the question.

The program runs until the connection ends. `on_connected` is a normal function: an `async def`
function never runs
([issue 28](https://github.com/JarbasHiveMind/hivemind-micropython-client/issues/28)).

---
[Home](index.md) · [API →](api.md)
