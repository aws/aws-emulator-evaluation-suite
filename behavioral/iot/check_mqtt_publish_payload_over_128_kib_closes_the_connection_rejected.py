"""mqtt-publish-payload-over-128-kib-closes-the-connection-rejected."""
from __future__ import annotations

import json
import os
import shutil
import ssl
import tempfile
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "mqtt-publish-payload-over-128-kib-closes-the-connection-rejected"
GROUP = "mqtt-data-plane"
SERVICES = ["iot"]

LIMIT = 128 * 1024


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _retire_certificate(iot, cert_id: str) -> None:
    """A certificate is deletable once it is INACTIVE and nothing is attached to it."""
    iot.update_certificate(certificateId=cert_id, newStatus="INACTIVE")
    iot.delete_certificate(certificateId=cert_id, forceDelete=True)


class _Session:
    """One MQTT 3.1.1 client over mutual TLS, driven by explicit loop calls (no reconnects)."""

    def __init__(self, ctx, host: str, pem_dir: str, client_id: str):
        import paho.mqtt.client as mqtt

        self.ctx, self.host, self.client_id = ctx, host, client_id
        self.client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id=client_id,
                                  protocol=mqtt.MQTTv311, clean_session=True)
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        tls.check_hostname = False
        tls.verify_mode = ssl.CERT_NONE
        tls.load_cert_chain(os.path.join(pem_dir, "device.crt"), os.path.join(pem_dir, "device.key"))
        self.client.tls_set_context(tls)
        self.received: list = []
        self.granted: dict = {}
        self.acked: set = set()
        self.connack = None
        self.dropped = False
        self.client.on_connect = self._on_connect
        self.client.on_subscribe = self._on_subscribe
        self.client.on_message = self._on_message
        self.client.on_publish = self._on_publish

    def _on_connect(self, _c, _u, _flags, reason, _props):
        self.connack = reason.value

    def _on_subscribe(self, _c, _u, mid, reasons, _props):
        self.granted[mid] = [r.value for r in reasons]

    def _on_message(self, _c, _u, msg):
        self.received.append((msg.topic, bytes(msg.payload)))

    def _on_publish(self, _c, _u, mid, _reason, _props):
        self.acked.add(mid)

    def drive(self, done, budget_s: float) -> bool:
        """Service the socket until ``done()`` holds or the budget ends; a lost link stops it."""
        deadline = time.monotonic() + budget_s
        while time.monotonic() < deadline:
            if done():
                return True
            if self.dropped:
                time.sleep(0.2)
                continue
            if self.client.loop(timeout=0.2) != 0:
                self.dropped = True
        return done()

    def connect(self) -> None:
        """CONNECT until CONNACK 0; the policy attachment reaches the broker eventually."""
        for attempt in range(8):
            self.connack, self.dropped = None, False
            try:
                self.client.connect(*self.ctx.endpoint_host(self.host, 8883), keepalive=60)
                self.drive(lambda: self.connack is not None or self.dropped, 20)
            except OSError:
                self.dropped = True
            if self.connack == 0 and not self.dropped:
                return
            time.sleep(min(2 * (attempt + 1), 10))
        raise AssertionError(
            f"client {self.client_id!r} got no CONNACK 0 (last {self.connack!r}, dropped {self.dropped})"
        )

    def close(self) -> None:
        if not self.dropped:
            try:
                self.client.disconnect()
                self.client.loop(timeout=0.5)
            except OSError:
                pass


def _device_identity(ctx, iot, prefix: str) -> str:
    """A policy scoped to ``prefix`` clients and topics, an active certificate, and its PEM files."""
    arn = f"arn:aws:iot:{ctx.region}:{ctx.account}"
    policy = f"{prefix}-policy"
    iot.create_policy(
        policyName=policy,
        policyDocument=json.dumps({"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": "iot:Connect", "Resource": f"{arn}:client/{prefix}-*"},
            {"Effect": "Allow", "Action": ["iot:Publish", "iot:Receive"],
             "Resource": f"{arn}:topic/{prefix}/*"},
            {"Effect": "Allow", "Action": "iot:Subscribe",
             "Resource": f"{arn}:topicfilter/{prefix}/*"},
        ]}),
        tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: iot.delete_policy(policyName=policy),
                             "ResourceNotFoundException"))
    cert = iot.create_keys_and_certificate(setAsActive=True)
    cert_id, cert_arn = cert["certificateId"], cert["certificateArn"]
    ctx.on_cleanup(_teardown(lambda: _retire_certificate(iot, cert_id),
                             "ResourceNotFoundException"))
    iot.attach_policy(policyName=policy, target=cert_arn)
    ctx.on_cleanup(_teardown(lambda: iot.detach_policy(policyName=policy, target=cert_arn),
                             "ResourceNotFoundException"))
    pem_dir = tempfile.mkdtemp(prefix="iot-device-")
    ctx.on_cleanup(lambda: shutil.rmtree(pem_dir, ignore_errors=True))
    with open(os.path.join(pem_dir, "device.crt"), "w") as fh:
        fh.write(cert["certificatePem"])
    with open(os.path.join(pem_dir, "device.key"), "w") as fh:
        fh.write(cert["keyPair"]["PrivateKey"])
    return pem_dir


def _publish(ctx, host, pem_dir, client_id, topic, payload, qos):
    """Open a publisher, send one message, and report (acknowledged, connection dropped)."""
    pub = _Session(ctx, host, pem_dir, client_id)
    pub.connect()
    ctx.on_cleanup(pub.close)
    info = pub.client.publish(topic, payload, qos=qos)
    pub.drive(lambda: info.mid in pub.acked or pub.dropped, 20)
    acked, dropped = info.mid in pub.acked, pub.dropped
    pub.close()
    return acked, dropped


@tags("axis:rejection", "cap:c6", "concern:data-plane", "concern:negative-classes", "dp:native",
      "plane:data")
def run(ctx) -> None:
    """An MQTT PUBLISH whose payload is exactly 128 KiB is acknowledged and delivered byte for
    byte; one byte more is not acknowledged, the broker closes that connection, nothing arrives.

    Reference: https://docs.aws.amazon.com/general/latest/gr/iot-core.html
    """
    iot = ctx.client("iot")
    prefix = ctx.unique_name("sim2real-payload-")
    pem_dir = _device_identity(ctx, iot, prefix)
    host = iot.describe_endpoint(endpointType="iot:Data-ATS")["endpointAddress"]
    topic = f"{prefix}/blob"

    listener = _Session(ctx, host, pem_dir, f"{prefix}-listener")
    listener.connect()
    ctx.on_cleanup(listener.close)
    _rc, mid = listener.client.subscribe(topic, qos=1)
    listener.drive(lambda: mid in listener.granted, 20)
    assert listener.granted.get(mid) == [1], (
        f"the subscription was granted {listener.granted.get(mid)!r}, expected [1]"
    )

    at_limit = bytes(i % 251 for i in range(LIMIT))
    started = time.monotonic()
    acked, dropped = _publish(ctx, host, pem_dir, f"{prefix}-pub-a", topic, at_limit, 1)
    assert (acked, dropped) == (True, False), (
        f"the {LIMIT}-byte publish: acknowledged {acked}, connection dropped {dropped}"
    )
    listener.drive(lambda: len(listener.received) >= 1, 60)
    latency = time.monotonic() - started
    got = [(t, len(p), p == at_limit) for t, p in listener.received]
    assert got == [(topic, LIMIT, True)], (
        f"the listener received (topic, size, identical) {got!r}, expected the one "
        f"{LIMIT}-byte payload unchanged"
    )

    over = at_limit + b"!"
    acked, dropped = _publish(ctx, host, pem_dir, f"{prefix}-pub-b", topic, over, 1)
    assert (acked, dropped) == (False, True), (
        f"the {LIMIT + 1}-byte publish: acknowledged {acked}, connection dropped {dropped}; "
        "expected no acknowledgement and a closed connection"
    )
    window = max(10.0, 3 * latency)
    listener.drive(lambda: len(listener.received) > 1, window)
    assert not listener.dropped, (
        f"the listener lost its connection within {window:.0f} s of the oversize publish, so "
        "an absent delivery would prove nothing"
    )
    late =[len(p) for _t, p in listener.received[1:]]
    assert late == [], (
        f"within {window:.0f} s of the oversize publish the listener received payloads of "
        f"{late!r} bytes, expected none"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
