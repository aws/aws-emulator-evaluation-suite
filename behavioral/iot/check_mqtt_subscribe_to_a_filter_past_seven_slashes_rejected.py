"""mqtt-subscribe-to-a-filter-past-seven-slashes-rejected."""
from __future__ import annotations

import importlib.util
import json
import shutil
import socket
import ssl
import tempfile
import time
from pathlib import Path

from botocore.exceptions import ClientError

from fidelity_tests_runner import RequiredToolMissing

from behavioral_harness import tags

CHECK = "mqtt-subscribe-to-a-filter-past-seven-slashes-rejected"
GROUP = "mqtt-limits"
SERVICES = ["iot"]

_SLASH_LIMIT = 7


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _retire_cert(iot, cert_id: str) -> None:
    """Deactivate, then delete the certificate once its policy is detached."""
    iot.update_certificate(certificateId=cert_id, newStatus="INACTIVE")
    pause = 1.0
    for attempt in range(8):
        try:
            iot.delete_certificate(certificateId=cert_id, forceDelete=True)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "DeleteConflictException" or attempt == 7:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 8.0)


def _topic(root: str, slashes: int) -> str:
    """A topic under ``root`` holding exactly ``slashes`` forward slashes."""
    return "/".join([root] + [f"l{i}" for i in range(slashes)])


class _Link:
    """One MQTT 3.1.1 connection over TLS with a device certificate."""

    def __init__(self, mqtt, ctx, host: str, certs: Path, client_id: str):
        self.mqtt, self.ctx, self.host, self.client_id = mqtt, ctx, host, client_id
        self.certs = certs
        self.inbox: list = []
        self.acked: set = set()
        self.granted: dict = {}
        self.closed = False
        self.client = None

    def _tls(self) -> ssl.SSLContext:
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        tls.check_hostname = False
        tls.verify_mode = ssl.CERT_NONE
        tls.load_cert_chain(certfile=str(self.certs / "d.crt"), keyfile=str(self.certs / "d.key"))
        return tls

    def open(self, attempts: int = 8) -> None:
        """Connect, retrying while the new policy propagates; at most one CONNECT per second."""
        pause = 1.5
        last = None
        for _ in range(attempts):
            c = self.mqtt.Client(self.mqtt.CallbackAPIVersion.VERSION2, client_id=self.client_id)
            c.tls_set_context(self._tls())
            state: dict = {}
            c.on_connect = lambda _c, _u, _f, rc, _p: state.setdefault("rc", rc)
            c.on_disconnect = lambda _c, _u, _f, rc, _p: state.setdefault("gone", rc)
            try:
                host, port = self.ctx.endpoint_host(self.host, 8883)
                c.connect(host, port, keepalive=60)
                until = time.monotonic() + 10
                while "rc" not in state and "gone" not in state and time.monotonic() < until:
                    c.loop(timeout=0.5)
            except (OSError, socket.gaierror) as exc:
                state["rc"] = exc
            last = state.get("rc", state.get("gone"))
            if "rc" in state and not isinstance(last, OSError) and not last.is_failure:
                self.client = c
                c.on_message = lambda _c, _u, m: self.inbox.append((m.topic, m.payload))
                c.on_publish = lambda _c, _u, mid, _rc, _p: self.acked.add(mid)
                c.on_subscribe = lambda _c, _u, mid, codes, _p: self.granted.setdefault(mid, codes)
                c.on_disconnect = lambda *_a: setattr(self, "closed", True)
                self.closed = False
                return
            try:
                c.disconnect()
            except OSError:
                pass
            time.sleep(pause)
            pause = min(pause * 2, 8.0)
        raise AssertionError(f"IoT Core never accepted the {len(self.client_id)}-byte client id; last {last!r}")

    def pump(self, done, budget_s: float) -> None:
        """Run the network loop until ``done()`` holds, the link closes or the budget ends."""
        until = time.monotonic() + budget_s
        while not done() and not self.closed and time.monotonic() < until:
            self.client.loop(timeout=0.5)

    def shut(self) -> None:
        if self.client is not None and not self.closed:
            self.client.disconnect()
            self.closed = True


def _policy(ctx, prefix: str) -> str:
    arn = f"arn:aws:iot:{ctx.region}:{ctx.account}"
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "iot:Connect", "Resource": f"{arn}:client/{prefix}-*"},
            {"Effect": "Allow", "Action": ["iot:Publish", "iot:Receive"], "Resource": f"{arn}:topic/{prefix}/*"},
            {"Effect": "Allow", "Action": "iot:Subscribe", "Resource": f"{arn}:topicfilter/{prefix}/*"},
        ],
    })


@tags("axis:rejection", "cap:c6", "concern:negative-classes", "concern:data-plane", "dp:native", "plane:data")
def run(ctx) -> None:
    """An MQTT SUBSCRIBE to a topic filter with 8 forward slashes closes the connection with no SUBACK,
    while 7-slash filters are granted and deliver, including to the same client once it reconnects.

    Reference: https://docs.aws.amazon.com/general/latest/gr/iot-core.html
    """
    if importlib.util.find_spec("paho") is None:
        raise RequiredToolMissing(["paho"], "module")
    import paho.mqtt.client as mqtt

    iot = ctx.client("iot")
    host = iot.describe_endpoint(endpointType="iot:Data-ATS")["endpointAddress"]
    prefix = ctx.unique_name("sim2real-subsl-")

    keys = iot.create_keys_and_certificate(setAsActive=True)
    cert_id, cert_arn = keys["certificateId"], keys["certificateArn"]
    ctx.on_cleanup(_teardown(lambda: _retire_cert(iot, cert_id), "ResourceNotFoundException"))
    policy = f"{prefix}-pol"
    iot.create_policy(policyName=policy, policyDocument=_policy(ctx, prefix),
                      tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: iot.delete_policy(policyName=policy), "ResourceNotFoundException"))
    iot.attach_policy(policyName=policy, target=cert_arn)
    ctx.on_cleanup(_teardown(lambda: iot.detach_policy(policyName=policy, target=cert_arn),
                             "ResourceNotFoundException"))

    certs = Path(tempfile.mkdtemp(prefix="sim2real-subsl-"))
    ctx.on_cleanup(lambda: shutil.rmtree(certs, ignore_errors=True))
    (certs / "d.crt").write_text(keys["certificatePem"])
    (certs / "d.key").write_text(keys["keyPair"]["PrivateKey"])

    at_limit = _topic(prefix, _SLASH_LIMIT)
    past_limit = _topic(prefix, _SLASH_LIMIT + 1)

    def granted_qos(link: _Link, topic_filter: str) -> list:
        mid = link.client.subscribe(topic_filter, qos=1)[1]
        link.pump(lambda: mid in link.granted, 20)
        return [int(code.value) for code in link.granted.get(mid, [])]

    control = _Link(mqtt, ctx, host, certs, f"{prefix}-ctl")
    control.open()
    ctx.on_cleanup(control.shut)
    granted = granted_qos(control, at_limit)
    assert granted == [1], f"the {_SLASH_LIMIT}-slash filter was granted {granted!r}, expected [1]"

    deep = _Link(mqtt, ctx, host, certs, f"{prefix}-deep")
    deep.open()
    ctx.on_cleanup(deep.shut)
    granted = granted_qos(deep, past_limit)
    assert (granted, deep.closed) == ([], True), (
        f"the {_SLASH_LIMIT + 1}-slash SUBSCRIBE: SUBACK {granted!r}, connection closed {deep.closed}; "
        "expected no SUBACK and a closed connection"
    )
    assert not control.closed, "the control subscriber lost its connection too"

    retry = _Link(mqtt, ctx, host, certs, f"{prefix}-deep")
    retry.open()
    ctx.on_cleanup(retry.shut)
    granted = granted_qos(retry, at_limit)
    assert granted == [1], f"the reconnected client's {_SLASH_LIMIT}-slash filter was granted {granted!r}"

    sender = _Link(mqtt, ctx, host, certs, f"{prefix}-pub")
    sender.open()
    ctx.on_cleanup(sender.shut)
    sent = sender.client.publish(at_limit, b"seven-deep", qos=1)
    until = time.monotonic() + 30
    want = (at_limit, b"seven-deep")
    while (want not in control.inbox or want not in retry.inbox or sent.mid not in sender.acked) \
            and time.monotonic() < until:
        for link in (sender, control, retry):
            link.client.loop(timeout=0.2)
    assert sent.mid in sender.acked, f"the {_SLASH_LIMIT}-slash PUBLISH got no PUBACK"
    assert (want in control.inbox, want in retry.inbox) == (True, True), (
        f"delivery of the {_SLASH_LIMIT}-slash message: control {want in control.inbox}, "
        f"reconnected client {want in retry.inbox}; expected both"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
