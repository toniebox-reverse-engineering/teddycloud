"""
The MQTT thread sends the queued messages and, while a send waits for the
broker's acknowledgement, already receives the next command. Handling that
command queues its new state. If the queue is still locked by the send, the
thread waits on itself and MQTT stops for good, while the web API keeps
answering.

    make test_py TESTS=mqtt_commands
"""

import http.client
import os
import socket
import threading
import time
from urllib.parse import urlparse

import pytest

BASE = urlparse(os.environ.get("TEDDYCLOUD_BASE_URL", "http://127.0.0.1:80"))
SANDBOX = os.environ.get("TC_SANDBOX")

SETTING = "toniebox.max_vol_spk"
COMMAND_TOPIC = "teddyCloud/toniebox-max_vol_spk/command"
STATUS_TOPIC = "teddyCloud/toniebox-max_vol_spk/status"

pytestmark = pytest.mark.skipif(not SANDBOX, reason="needs the sandbox from tests/py/with_server.sh")


def api(method, path, body=None):
    conn = http.client.HTTPConnection(BASE.hostname, BASE.port, timeout=10)
    try:
        conn.request(method, path, body)
        resp = conn.getresponse()
        return resp.status, resp.read().decode(errors="replace")
    finally:
        conn.close()


def set_setting(name, value):
    # The answer is 200 either way; only the body tells whether the value was taken.
    assert api("POST", f"/api/settings/set/{name}", value)[1].strip() == "OK", f"{name} was not set to {value}"


def remaining_length(length):
    encoded = bytearray()
    while True:
        byte = length % 128
        length //= 128
        encoded.append(byte | 0x80 if length else byte)
        if not length:
            return bytes(encoded)


def publish_packet(topic, payload):
    topic = topic.encode()
    body = len(topic).to_bytes(2, "big") + topic + payload.encode()
    return b"\x30" + remaining_length(len(body)) + body


class Broker:
    """Just enough of an MQTT 3.1.1 broker for one client connection: it
    accepts the connection and subscriptions, acknowledges what the client
    publishes and records it by topic. An armed command is sent in answer to
    the client's next QoS 1 publish, before its PUBACK, so it arrives while
    that publish waits."""

    def __init__(self):
        self.listener = socket.socket()
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(1)
        self.port = self.listener.getsockname()[1]
        self.client = None
        # The test thread and the serve thread both write to the client; the
        # lock keeps their packets whole and makes arming and sending atomic.
        self.lock = threading.Lock()
        self.subscribed = threading.Event()
        self.armed = None
        self.sent_armed = threading.Event()
        self.published = {}
        self.subscriptions = []
        self.suback_delay = 0
        threading.Thread(target=self.serve, daemon=True).start()

    def serve(self):
        self.client, _ = self.listener.accept()
        try:
            while True:
                kind, flags, body = self.read_packet()
                if kind == 0x10:  # CONNECT
                    self.write(b"\x20\x02\x00\x00")
                elif kind == 0x80:  # SUBSCRIBE: grant QoS 0 for each topic filter
                    filters, pos = 0, 2
                    while pos < len(body):
                        length = int.from_bytes(body[pos:pos + 2], "big")
                        self.subscriptions.append(body[pos + 2:pos + 2 + length].decode())
                        pos += 2 + length + 1
                        filters += 1
                    time.sleep(self.suback_delay)
                    self.write(b"\x90" + remaining_length(2 + filters) + body[:2] + b"\x00" * filters)
                    self.subscribed.set()
                elif kind == 0x30:  # PUBLISH from the client
                    qos = (flags >> 1) & 3
                    topic_length = int.from_bytes(body[:2], "big")
                    topic = body[2:2 + topic_length].decode()
                    payload = body[2 + topic_length + (2 if qos else 0):].decode(errors="replace")
                    self.published.setdefault(topic, []).append(payload)
                    if qos:
                        packet_id = body[2 + topic_length:4 + topic_length]
                        with self.lock:
                            if self.armed and qos == 1:
                                self.client.sendall(self.armed)
                                self.armed = None
                                self.sent_armed.set()
                            self.client.sendall((b"\x40\x02" if qos == 1 else b"\x50\x02") + packet_id)
                elif kind == 0x60:  # PUBREL
                    self.write(b"\x70\x02" + body[:2])
                elif kind == 0xC0:  # PINGREQ
                    self.write(b"\xd0\x00")
        except OSError:
            pass

    def read_packet(self):
        header = self.read(1)[0]
        length, shift = 0, 0
        while True:
            byte = self.read(1)[0]
            length |= (byte & 0x7F) << shift
            shift += 7
            if not byte & 0x80:
                break
        return header & 0xF0, header & 0x0F, self.read(length)

    def read(self, count):
        data = b""
        while len(data) < count:
            chunk = self.client.recv(count - len(data))
            if not chunk:
                raise OSError("client closed the connection")
            data += chunk
        return data

    def write(self, data):
        with self.lock:
            self.client.sendall(data)

    def send_and_arm(self, now, armed):
        with self.lock:
            self.client.sendall(now)
            self.armed = armed

    def close(self):
        for sock in (self.client, self.listener):
            if sock:
                sock.close()


def setting():
    return api("GET", f"/api/settings/get/{SETTING}")[1].strip()


def wait_until(check, seconds):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if check():
            return True
        time.sleep(0.2)
    return False


@pytest.fixture
def broker():
    broker = Broker()
    set_setting("mqtt.hostname", "127.0.0.1")
    set_setting("mqtt.port", str(broker.port))
    # QoS 1 makes every publish wait for its PUBACK, which is where commands
    # get handled in the middle of a send. With QoS 0 a send reads only when
    # it finds a packet half received, which is too rare to test.
    set_setting("mqtt.qosLevel", "1")
    set_setting("mqtt.enabled", "true")
    try:
        assert broker.subscribed.wait(30), "teddyCloud did not connect to the test broker"
        yield broker
    finally:
        api("POST", "/api/settings/set/mqtt.enabled", "false")
        api("POST", "/api/settings/set/mqtt.qosLevel", "0")
        broker.close()


def test_command_arriving_during_a_publish_keeps_mqtt_working(broker):
    set_setting(SETTING, "1")
    # The first command makes sure there is a QoS 1 publish to answer even when
    # the publishes after connecting are already done.
    broker.send_and_arm(publish_packet(COMMAND_TOPIC, "2"), publish_packet(COMMAND_TOPIC, "3"))
    assert broker.sent_armed.wait(20), "teddyCloud sent no QoS 1 publish to answer"

    # The setting changes before its new state is queued, so the value alone
    # does not show whether the thread survived; the state message does.
    assert wait_until(lambda: setting() == "3", 10), "the command that arrived during a publish was not handled"
    assert wait_until(lambda: "3" in broker.published.get(STATUS_TOPIC, []), 10), "the state after that command was not published"

    broker.write(publish_packet(COMMAND_TOPIC, "0"))
    assert wait_until(lambda: setting() == "0", 10), "a later command was not handled"
    assert wait_until(lambda: "0" in broker.published.get(STATUS_TOPIC, []), 10), "the state after the later command was not published"
