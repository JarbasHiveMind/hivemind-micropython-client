"""The ``3rdparty`` message type: a message of an application that uses the hive."""
import asyncio
import json

import pytest

from hivemind.binary import decode, encode
from hivemind.client import HiveMindClient, STATE_CONNECTING, STATE_READY
from hivemind_bus_client.encryption import encrypt_as_json

from test_integration import _CIPHER, _ENCODING, _PASSWORD, MockHub, MockWebSocket

PAYLOAD = {"app": "chess", "move": "e4"}
THIRD_PARTY = {"msg_type": "3rdparty", "payload": PAYLOAD}


def test_a_binary_frame_carries_the_type_as_code_11():
    frame = encode(11, 0, b"{}", json.dumps(PAYLOAD).encode())

    decoded = decode(frame)

    assert decoded["msg_type"] == 11
    assert json.loads(decoded["payload"]) == PAYLOAD


@pytest.mark.parametrize("envelope", [
    THIRD_PARTY,
    {"msg_type": "propagate", "payload": THIRD_PARTY},
    {"msg_type": "broadcast", "payload": THIRD_PARTY},
], ids=["direct", "propagate", "broadcast"])
def test_a_third_party_message_reaches_its_callback(envelope):
    client = HiveMindClient(
        host="mock", port=0, username="u", access_key="k",
        password=_PASSWORD, site_id="mock-sat", reconnect_ms=0,
        legacy_hub=True,  # MockHub only speaks the v0-v2 password handshake
    )
    hub = MockHub()
    client._ws = MockWebSocket(hub)
    third_party, bus = [], []
    client.on_third_party = third_party.append
    client.on_bus_message = lambda *message: bus.append(message)

    async def exchange():
        client._session_id = client._generate_session_id()
        client._set_state(STATE_CONNECTING)
        receiving = asyncio.ensure_future(client._receive_loop())
        while client.state != STATE_READY:
            await asyncio.sleep(0)
        client._ws.queue_server(encrypt_as_json(
            hub.key, json.dumps(envelope),
            _CIPHER, _ENCODING))
        while not client._ws._inbox.empty():
            await asyncio.sleep(0)
        await asyncio.sleep(0)
        receiving.cancel()

    asyncio.run(asyncio.wait_for(exchange(), timeout=30))

    assert third_party == [PAYLOAD]
    assert bus == []
