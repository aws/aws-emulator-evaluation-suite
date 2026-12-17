"""mqtt-shared-subscription-without-share-topicfilter-grant-rejected."""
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

CHECK = "mqtt-shared-subscription-without-share-topicfilter-grant-rejected"
GROUP = "mqtt-shared-subscriptions"
SERVICES = ["iot"]

# SUBACK reason code 0x87, Not authorized.
_NOT_AUTHORIZED = 135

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


def _held_back(read, window_s: float) -> list:
    """What ``read()`` shows over ``window_s`` seconds, returned early once it shows anything."""
    deadline = time.monotonic() + window_s
    while True:
        seen = read()
        if seen or time.monotonic() >= deadline:
            return seen
        time.sleep(0.5)


@tags("axis:rejection", "cap:c6", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:native",
      "plane:data")
def run(ctx) -> None:
    """A policy granting iot:Subscribe on a topic filter does not grant its $share form: that
    SUBSCRIBE is refused as not authorized until a policy version names topicfilter/$share/... too.

    Reference: https://docs.aws.amazon.com/iot/latest/developerguide/mqtt.html
    """
    iot = ctx.client("iot")
    broker = _broker(ctx)
    workdir = tempfile.mkdtemp(prefix="sim2real-ssp-")
    ctx.on_cleanup(lambda: shutil.rmtree(workdir, ignore_errors=True))

    base = ctx.unique_name("sim2real-ssp")
    topic = f"{base}/jobs"
    share = "crew"
    arn = f"arn:aws:iot:{ctx.region}:{ctx.account}"
    plain_only = [
        {"Effect": "Allow", "Action": "iot:Connect", "Resource": f"{arn}:client/{base}-*"},
        {"Effect": "Allow", "Action": ["iot:Publish", "iot:Receive"], "Resource": f"{arn}:topic/{topic}"},
        {"Effect": "Allow", "Action": "iot:Subscribe", "Resource": f"{arn}:topicfilter/{topic}"},
    ]
    identity = _device_identity(ctx, iot, plain_only, workdir)

    sender = _Mqtt5(ctx, broker, identity, f"{base}-send")
    watcher = _Mqtt5(ctx, broker, identity, f"{base}-watch")
    granted = watcher.subscribe(topic)
    assert granted == [1], f"the plain SUBSCRIBE was answered {granted!r}, expected QoS 1 granted"
    member = _Mqtt5(ctx, broker, identity, f"{base}-m0")
    refused = member.subscribe(f"$share/{share}/{topic}")
    assert refused == [_NOT_AUTHORIZED], (
        f"a $share SUBSCRIBE the policy does not name was answered SUBACK {refused!r} with disconnects "
        f"{member.disconnects!r}, expected [{_NOT_AUTHORIZED}]"
    )

    began = time.monotonic()
    first = b"first"
    sender.publish(topic, first)
    _until(lambda: watcher.payloads(topic), lambda got: first in got, 60,
           "the plain subscription never delivered a publish")
    latency = time.monotonic() - began
    window = max(10.0, 3 * latency)
    leaked = _held_back(lambda: sorted(member.payloads(topic)), window)
    assert leaked == [], f"the refused $share SUBSCRIBE still delivered {leaked!r} within {window:.0f}s"

    first_version = iot.get_policy(policyName=identity["policy"])["defaultVersionId"]
    widened = plain_only[:2] + [{"Effect": "Allow", "Action": "iot:Subscribe", "Resource": [
        f"{arn}:topicfilter/{topic}", f"{arn}:topicfilter/$share/{share}/{topic}"]}]
    made = iot.create_policy_version(policyName=identity["policy"], setAsDefault=True,
                                     policyDocument=json.dumps({"Version": "2012-10-17", "Statement": widened}))
    assert made["isDefaultVersion"] is True, f"the new policy version is not the default: {made!r}"
    # The first version is no longer the default; a policy is deleted only once its other versions are.
    ctx.on_cleanup(_teardown(lambda: iot.delete_policy_version(policyName=identity["policy"], policyVersionId=first_version),
                             "ResourceNotFoundException"))

    # A fresh session per attempt, so each SUBSCRIBE is judged against the policy as it now stands.
    answers = []
    for attempt in range(1, 9):
        joined = _Mqtt5(ctx, broker, identity, f"{base}-m{attempt}")
        answers.append(joined.subscribe(f"$share/{share}/{topic}"))
        if answers[-1] == [1]:
            break
        joined.close()
        time.sleep(min(2 * attempt, 10))
    assert answers[-1] == [1], f"the $share SUBSCRIBE was never granted after the policy named it: {answers!r}"
    assert set(map(tuple, answers[:-1])) <= {(_NOT_AUTHORIZED,)}, (
        f"before it was granted the $share SUBSCRIBE was answered {answers[:-1]!r}, expected only "
        f"[{_NOT_AUTHORIZED}]"
    )
    second = b"second"
    sender.publish(topic, second)
    _until(lambda: joined.payloads(topic), lambda got: second in got, 60,
           "the granted $share subscription never delivered a publish")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
