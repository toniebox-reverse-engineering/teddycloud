"""
Home Assistant does not keep the entities and their states over a restart: the
entities read "unknown" until they are sent again. teddyCloud sends them once a
minute, so they were missing for up to that long. Home Assistant says "online"
on homeassistant/status when it has started, and they are now sent then, and
once more a moment later: Home Assistant listens for the state of an entity
only after it got to know the entity.

    make test_py TESTS=mqtt_ha_birth
"""

import os
import time

import pytest

from test_mqtt_commands import broker, publish_packet, wait_until  # noqa: F401

pytestmark = pytest.mark.skipif(not os.environ.get("TC_SANDBOX"), reason="needs the sandbox from tests/py/with_server.sh")

STATUS_TOPIC = "homeassistant/status"
STATE = "teddyCloud/toniebox-max_vol_spk/status"  # a state of the server, sent with every round
AVAILABILITY = "teddyCloud/status"


def sent(broker, topic):  # noqa: F811
    return len(broker.published.get(topic, []))


def entities(broker):  # noqa: F811
    return [t for t in list(broker.published) if t.startswith("homeassistant/") and t.endswith("/config")]


def test_states_are_sent_again_when_home_assistant_has_started(broker):  # noqa: F811
    assert wait_until(lambda: STATUS_TOPIC in broker.subscriptions, 30), broker.subscriptions
    # two rounds follow the connection, the next one is a minute away
    assert wait_until(lambda: sent(broker, STATE) >= 2, 30), "no states of the server after connecting"
    time.sleep(2)

    broker.published.clear()
    broker.write(publish_packet(STATUS_TOPIC, "offline"))  # Home Assistant shutting down
    time.sleep(5)
    assert not sent(broker, STATE), "the states were sent without Home Assistant having started"

    broker.write(publish_packet(STATUS_TOPIC, "online"))
    assert wait_until(lambda: sent(broker, STATE) >= 1, 5), "the states were not sent again when Home Assistant started"
    assert entities(broker), "the entities were not sent again when Home Assistant started"
    assert sent(broker, AVAILABILITY) >= 1, "the availability was not sent again when Home Assistant started"
    # Home Assistant has the entities now and listens for their states
    time.sleep(2)
    assert sent(broker, STATE) == 1, "the second round came before Home Assistant can listen for it"
    assert wait_until(lambda: sent(broker, STATE) >= 2, 10), "the states were not sent a second time"
    time.sleep(8)
    assert sent(broker, STATE) == 2, "more than two rounds"
