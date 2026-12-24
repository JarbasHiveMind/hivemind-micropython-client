# Getting started
<!-- agent-hint
covers: the server, the access key, the PSK and the device key, a full program
source: hivemind/client.py; hivemind-core add-client, derive-psk and listen
generated: no
verify: for f in psk noise_static_key on_bus_message on_connected send_utterance; do grep -q "$f" docs/getting-started.md && grep -q "$f" hivemind/client.py || exit 1; done
see: api.md
-->

At the end of this page a program sends text to your assistant and prints the answer.

You need three things:

- A computer with Python 3.10 or later, for the client.
- A server that runs [hivemind-core](https://github.com/JarbasHiveMind/HiveMind-core) 5. The server
  needs Python 3.11 or later.
- [uv](https://docs.astral.sh/uv/) on both computers.

## 1. Install the client

```bash
git clone https://github.com/JarbasHiveMind/hivemind-micropython-client
cd hivemind-micropython-client
uv venv
uv pip install websockets
```

On CPython, `websockets` is required. A version 3 session needs no other package.

`mpremote mip install github:JarbasHiveMind/hivemind-micropython-client` copies the files to a
device, but not `version.py`
([issue 26](https://github.com/JarbasHiveMind/hivemind-micropython-client/issues/26)). The client
does not run on a standard MicroPython build: see [On a device](troubleshooting.md#on-a-device).

## 2. Prepare the server

Do this step on the server. Make an environment, activate it, and install hivemind-core as a
prerelease:

```bash
uv venv ~/hivemind-server
. ~/hivemind-server/bin/activate
uv pip install --prerelease=allow hivemind-core
```

Activate this environment in each new terminal of the server.

The server passes each question to an agent, and without an agent you get no answer. The default
agent is OpenVoiceOS on the same computer.
[Install and run a server](https://github.com/JarbasHiveMind/HiveMind-core/blob/dev/docs/install-and-run.md)
shows how to set the agent.

Make an access key and allow the message type that the program sends:

```bash
hivemind-core add-client --name esp32 --allow recognizer_loop:utterance
```

The command prints a Node ID number, an access key and a password. Without `--allow`, the server
refuses every bus message of the client.

Start the server, and let it run:

```bash
hivemind-core listen
```

## 3. Make the device keys

The server and the client prove to each other that they know the password. Other clients make a key
from the password with argon2id. A microcontroller cannot do that, so you make the key on a
computer. In a second terminal on the server, run:

```bash
. ~/hivemind-server/bin/activate
NODE_ID=$(python3 -c 'import json, pathlib; print(json.loads((pathlib.Path.home() / ".config/hivemind/hivemind-core/_identity.json").read_text())["public_key"])') &&
hivemind-core derive-psk --password "the password from step 2" --node-id "$NODE_ID"
```

The command prints the pre-shared key (PSK): 64 hexadecimal characters. The node ID is the public
key of the server, not the number that `add-client` prints. The PSK is valid for this server and
this password only.

The server makes its identity file when it starts. If that file is missing but
`~/.config/hivemind/_identity.json` exists, the server uses the second file. Then put the path of the
second file in the command.

The device also needs its own key, which stays the same for each connection:

```bash
python3 -c "import secrets; print(secrets.token_hex(32))"
```

hivemind-core remembers the first key of each client and refuses another one. Keep both keys
secret, as you do with the password.

## 4. Send text

Save this as `ask.py` in the repository folder on the client computer:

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

The program prints `Connected`. Then it prints `Answer:` and each sentence that the assistant
speaks.

The program runs until the connection ends. `on_connected` must be a normal function, because an
`async def` function never runs
([issue 28](https://github.com/JarbasHiveMind/hivemind-micropython-client/issues/28)).

---
[Home](index.md) · [API →](api.md)
