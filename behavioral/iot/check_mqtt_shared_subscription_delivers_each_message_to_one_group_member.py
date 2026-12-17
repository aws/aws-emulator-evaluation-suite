"""mqtt-shared-subscription-delivers-each-message-to-one-group-member."""
from __future__ import annotations

import json
import os
import shutil
import socket
import ssl
import tempfile
import threading
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "mqtt-shared-subscription-delivers-each-message-to-one-group-member"
GROUP = "mqtt-shared-subscriptions"
SERVICES = ["iot"]

_BATCH = 12


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, unless the code says it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _broker(ctx) -> tuple:
    """The ATS data endpoint the account publishes, as (host, port), once its name resolves."""
    published = ctx.client("iot").describe_endpoint(endpointType="iot:Data-ATS")["endpointAddress"]
    host, port = ctx.endpoint_host(published, 8883)
    deadline = time.monotonic() + 150
    while True:
        try:
            socket.getaddrinfo(host, port)
            return host, port
        except OSError as exc:
            if time.monotonic() > deadline:
                raise AssertionError(f"the published data endpoint never resolved: {exc!r}") from exc
            time.sleep(2)


def _retire_certificate(iot, cert_id: str, cert_arn: str) -> None:
    """Detach every policy, deactivate, then delete: AWS refuses to delete an active certificate."""
    for attached in iot.list_attached_policies(target=cert_arn)["policies"]:
        iot.detach_policy(policyName=attached["policyName"], target=cert_arn)
    iot.update_certificate(certificateId=cert_id, newStatus="INACTIVE")
    iot.delete_certificate(certificateId=cert_id, forceDelete=True)


def _device_identity(ctx, iot, statements: list, workdir: str) -> dict:
    """A policy holding ``statements`` and an active certificate it is attached to, as PEM files."""
    policy = ctx.unique_name("sim2real-sspol-")
    iot.create_policy(
        policyName=policy,
        policyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}),
        tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: iot.delete_policy(policyName=policy), "ResourceNotFoundException"))
    made = iot.create_keys_and_certificate(setAsActive=True)
    cert_id, cert_arn = made["certificateId"], made["certificateArn"]
    ctx.on_cleanup(_teardown(lambda: _retire_certificate(iot, cert_id, cert_arn), "ResourceNotFoundException"))
    iot.attach_policy(policyName=policy, target=cert_arn)
    cert_file = os.path.join(workdir, "device.crt")
    key_file = os.path.join(workdir, "device.key")
    with open(cert_file, "w") as fh:
        fh.write(made["certificatePem"])
    with open(key_file, "w") as fh:
        fh.write(made["keyPair"]["PrivateKey"])
    return {"policy": policy, "cert": cert_file, "key": key_file}


class _Mqtt5:
    """One mutually authenticated MQTT 5 connection and what the broker sent back on it."""

    def __init__(self, ctx, broker: tuple, identity: dict, client_id: str):
        import paho.mqtt.client as mqtt

        self.client_id = client_id
        self.connack = None
        self.subacks: dict = {}
        self.inbox: list = []
        self.disconnects: list = []
        self._lock = threading.Lock()
        self._ready = threading.Event()
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        tls.check_hostname = False
        tls.verify_mode = ssl.CERT_NONE
        tls.load_cert_chain(identity["cert"], identity["key"])
        self.client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id=client_id,
                                  protocol=mqtt.MQTTv5)
        self.client.tls_set_context(tls)
        self.client.on_connect = self._on_connect
        self.client.on_subscribe = self._on_subscribe
        self.client.on_message = self._on_message
        self.client.on_disconnect = self._on_disconnect
        ctx.on_cleanup(self.close)
        self._open(broker)

    def _on_connect(self, _c, _u, _flags, reason, props):
        self.connack = (int(reason.value), props)
        self._ready.set()

    def _on_subscribe(self, _c, _u, mid, reasons, _props):
        with self._lock:
            self.subacks[mid] = [int(r.value) for r in reasons]

    def _on_message(self, _c, _u, msg):
        with self._lock:
            self.inbox.append((msg.topic, bytes(msg.payload), bool(msg.retain)))

    def _on_disconnect(self, _c, _u, _flags, reason, _props):
        with self._lock:
            self.disconnects.append(int(reason.value))
        self._ready.set()

    def _open(self, broker: tuple) -> None:
        """Connect, retrying while the new certificate's policy attachment reaches the broker."""
        last = None
        for attempt in range(8):
            self._ready.clear()
            self.connack = None
            try:
                self.client.connect(broker[0], broker[1], keepalive=60, clean_start=True)
                self.client.loop_start()
                if self._ready.wait(20) and self.connack and self.connack[0] == 0:
                    return
                last = self.connack
            except (OSError, ssl.SSLError) as exc:
                last = exc
            self.client.loop_stop()
            time.sleep(min(2 * (attempt + 1), 8))
        raise AssertionError(f"{self.client_id!r} got no successful CONNACK; last outcome {last!r}")

    def subscribe(self, topic_filter: str, properties=None) -> list:
        """SUBSCRIBE at QoS 1 and return the SUBACK reason codes."""
        _rc, mid = self.client.subscribe(topic_filter, qos=1, properties=properties)
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            with self._lock:
                if mid in self.subacks:
                    return self.subacks[mid]
                if self.disconnects:
                    return []
            time.sleep(0.1)
        raise AssertionError(f"no SUBACK for {topic_filter!r} on {self.client_id!r} within 30s")

    def publish(self, topic: str, payload: bytes, retain: bool = False) -> None:
        info = self.client.publish(topic, payload, qos=1, retain=retain)
        info.wait_for_publish(timeout=30)
        assert info.is_published(), f"no PUBACK for a QoS 1 publish to {topic!r} within 30s"

    def payloads(self, topic: str) -> set:
        with self._lock:
            return {p for t, p, _r in self.inbox if t == topic}

    def deliveries(self, topic: str) -> list:
        """Every payload delivered on ``topic``, one entry per delivery, repeats kept."""
        with self._lock:
            return [p for t, p, _r in self.inbox if t == topic]

    def topics(self) -> set:
        with self._lock:
            return {t for t, _p, _r in self.inbox}

    def close(self) -> None:
        self.client.disconnect()
        self.client.loop_stop()


def _until(read, done, budget_s: float, what: str):
    """Poll ``read()`` until ``done(value)``; raise naming ``what`` and the last value otherwise."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} within {budget_s}s; last read {value!r}")
        time.sleep(0.5)


def _arrived(seen, budget_s: float) -> bool:
    """Whether ``seen()`` turns true within ``budget_s`` seconds, polled every 0.2 s."""
    deadline = time.monotonic() + budget_s
    while True:
        if seen():
            return True
        if time.monotonic() > deadline:
            return False
        time.sleep(0.2)


@tags("axis:happy-path", "cap:c6", "concern:data-plane", "dp:native", "plane:data")
def run(ctx) -> None:
    """Each message published to a topic reaches exactly one member of a $share group subscribed
    to it, once, and none is lost, while a plain subscriber to the same topic receives every one.

    Reference: https://docs.aws.amazon.com/iot/latest/developerguide/mqtt.html
    """
    iot = ctx.client("iot")
    broker = _broker(ctx)
    workdir = tempfile.mkdtemp(prefix="sim2real-ss-")
    ctx.on_cleanup(lambda: shutil.rmtree(workdir, ignore_errors=True))

    base = ctx.unique_name("sim2real-ss")
    topic = f"{base}/feed"
    share = "workers"
    arn = f"arn:aws:iot:{ctx.region}:{ctx.account}"
    identity = _device_identity(ctx, iot, [
        {"Effect": "Allow", "Action": "iot:Connect", "Resource": f"{arn}:client/{base}-*"},
        {"Effect": "Allow", "Action": ["iot:Publish", "iot:Receive"], "Resource": f"{arn}:topic/{topic}"},
        {"Effect": "Allow", "Action": "iot:Subscribe", "Resource": [
            f"{arn}:topicfilter/{topic}", f"{arn}:topicfilter/$share/{share}/{topic}"]},
    ], workdir)

    members = [_Mqtt5(ctx, broker, identity, f"{base}-m{i}") for i in (1, 2)]
    watcher = _Mqtt5(ctx, broker, identity, f"{base}-watch")
    sender = _Mqtt5(ctx, broker, identity, f"{base}-send")
    for member in members:
        granted = member.subscribe(f"$share/{share}/{topic}")
        assert granted == [1], f"the shared SUBSCRIBE was answered {granted!r}, expected QoS 1 granted"
    granted = watcher.subscribe(topic)
    assert granted == [1], f"the plain SUBSCRIBE was answered {granted!r}, expected QoS 1 granted"

    # A subscription can start matching a little after its SUBACK: probe until both paths deliver.
    def group_got(p: bytes) -> bool:
        return any(p in m.payloads(topic) for m in members)

    def both_paths_got(p: bytes) -> bool:
        return p in watcher.payloads(topic) and group_got(p)

    for n in range(10):
        probe = f"probe-{n}".encode()
        sender.publish(topic, probe)
        if _arrived(lambda p=probe: both_paths_got(p), 4):
            break
    else:
        raise AssertionError(
            f"no probe reached both the plain and the shared subscription; watcher saw "
            f"{sorted(watcher.payloads(topic))!r}, members saw {[sorted(m.payloads(topic)) for m in members]!r}"
        )

    sent = {f"item-{i:02d}".encode() for i in range(_BATCH)}
    for payload in sorted(sent):
        sender.publish(topic, payload)

    _until(lambda: watcher.payloads(topic) & sent, lambda got: got == sent, 60,
           "the plain subscriber never received every published message")
    _until(lambda: [m.payloads(topic) & sent for m in members],
           lambda got: (got[0] | got[1]) == sent, 60,
           "the shared group never received every published message between its members")

    per_member = [[p for p in m.deliveries(topic) if p in sent] for m in members]
    counts = {p: sum(d.count(p) for d in per_member) for p in sent}
    repeated = sorted(p for p, n in counts.items() if n != 1)
    assert repeated == [], (
        f"{len(repeated)} message(s) were delivered to the shared group other than exactly once: "
        f"{[(p, counts[p]) for p in repeated]!r}; per-member delivery counts {[len(d) for d in per_member]!r}"
    )
    for member in members:
        delivered_on = member.topics()
        assert delivered_on <= {topic}, (
            f"a shared member received messages on {sorted(delivered_on)!r}, expected the topic name "
            f"{topic!r} without the $share prefix"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
