"""list-subscriptions-pages-through-live-client-filters."""
from __future__ import annotations

import importlib.util
import json
import os
import ssl
import tempfile
import threading
import time

from botocore.exceptions import ClientError

from fidelity_tests_runner import RequiredToolMissing

from behavioral_harness import tags

CHECK = "list-subscriptions-pages-through-live-client-filters"
GROUP = "client-subscriptions"
SERVICES = ["iot-data"]


def _gone_ok(fn) -> None:
    """Run a teardown step; only ResourceNotFoundException counts as already gone."""
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _drop_certificate(iot, cert_id: str, cert_arn: str, policy: str) -> None:
    """Detach the policy, deactivate, then delete the certificate."""
    _gone_ok(lambda: iot.detach_policy(policyName=policy, target=cert_arn))
    _gone_ok(lambda: iot.update_certificate(certificateId=cert_id, newStatus="INACTIVE"))
    _gone_ok(lambda: iot.delete_certificate(certificateId=cert_id, forceDelete=True))


def _listed(iot_data, client_id: str) -> tuple[list[dict], list[int]]:
    """Every subscription of ``client_id`` with maxResults=1, and the size of each page."""
    subs: list[dict] = []
    sizes: list[int] = []
    token = None
    while True:
        kwargs = {"clientId": client_id, "maxResults": 1}
        if token:
            kwargs["nextToken"] = token
        page = iot_data.list_subscriptions(**kwargs)
        batch = page.get("subscriptions", [])
        subs.extend(batch)
        sizes.append(len(batch))
        token = page.get("nextToken")
        if not token:
            return subs, sizes
        if len(sizes) > 12:
            raise AssertionError(f"ListSubscriptions kept issuing tokens past {len(sizes)} pages")


def _listed_until(iot_data, client_id: str, want: dict[str, int], budget_s: float = 30.0):
    """Poll the paged listing until its {filter: qos} equals ``want``; raise with the last view."""
    deadline = time.monotonic() + budget_s
    while True:
        subs, sizes = _listed(iot_data, client_id)
        view = {s["topicFilter"]: s["qos"] for s in subs}
        if view == want:
            return subs, sizes
        if time.monotonic() > deadline:
            raise AssertionError(f"ListSubscriptions settled on {view!r}, expected {want!r}")
        time.sleep(1)


@tags("axis:happy-path", "cap:c6", "concern:data-plane", "concern:representation", "dp:native",
      "plane:data")
def run(ctx) -> None:
    """ListSubscriptions pages one filter at a time through every filter a live client holds,
    each with its granted QoS and none repeated, and drops a filter once the client unsubscribes.

    Reference: https://docs.aws.amazon.com/iot/latest/developerguide/mqtt.html
    """
    missing = [m for m in ("paho",) if importlib.util.find_spec(m) is None]
    if missing:
        raise RequiredToolMissing(missing, "module")
    import paho.mqtt.client as mqtt

    iot = ctx.client("iot")
    iot_data = ctx.client("iot-data")
    client_id = ctx.unique_name("sim2real-iotdata-lsub-")
    root = f"sim2real/{client_id}"
    want = {f"{root}/cmd": 1, f"{root}/telemetry": 0, f"{root}/+/alarm": 1}

    prefix = f"arn:aws:iot:{ctx.region}:{ctx.account}"
    policy_name = ctx.unique_name("sim2real-iotdata-lsub-pol-")
    document = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "iot:Connect",
             "Resource": f"{prefix}:client/{client_id}"},
            {"Effect": "Allow", "Action": "iot:Subscribe",
             "Resource": f"{prefix}:topicfilter/{root}/*"},
        ],
    }
    iot.create_policy(policyName=policy_name, policyDocument=json.dumps(document),
                      tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda: _gone_ok(lambda: iot.delete_policy(policyName=policy_name)))

    cert = iot.create_keys_and_certificate(setAsActive=True)
    cert_id, cert_arn = cert["certificateId"], cert["certificateArn"]
    ctx.on_cleanup(lambda: _drop_certificate(iot, cert_id, cert_arn, policy_name))
    iot.attach_policy(policyName=policy_name, target=cert_arn)

    workdir = tempfile.mkdtemp(prefix="sim2real-iotdata-lsub-")
    cert_path = os.path.join(workdir, "device.pem")
    key_path = os.path.join(workdir, "device.key")
    with open(cert_path, "w") as fh:
        fh.write(cert["certificatePem"])
    with open(key_path, "w") as fh:
        fh.write(cert["keyPair"]["PrivateKey"])
    ctx.on_cleanup(lambda: (os.unlink(cert_path), os.unlink(key_path), os.rmdir(workdir)))

    host, port = ctx.endpoint_host(
        iot.describe_endpoint(endpointType="iot:Data-ATS")["endpointAddress"], 8883)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    tls.check_hostname = False
    tls.verify_mode = ssl.CERT_NONE
    tls.load_cert_chain(cert_path, key_path)

    connected = threading.Event()
    acks: dict[int, threading.Event] = {}
    granted: dict[int, list] = {}
    status = {"rc": None}

    def on_connect(_c, _u, _f, rc, *_rest):
        status["rc"] = int(rc)
        if int(rc) == 0:
            connected.set()

    def on_subscribe(_c, _u, mid, codes, *_rest):
        granted[mid] = [int(getattr(c, "value", c)) for c in codes]
        acks.setdefault(mid, threading.Event()).set()

    def on_unsubscribe(_c, _u, mid, *_rest):
        acks.setdefault(mid, threading.Event()).set()

    client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION1, client_id=client_id,
                         clean_session=True)
    client.tls_set_context(tls)
    client.on_connect = on_connect
    client.on_subscribe = on_subscribe
    client.on_unsubscribe = on_unsubscribe

    # The retry covers the new certificate's policy reaching the gateway and, in an account
    # whose data endpoint was just described for the first time, that endpoint's DNS settling.
    last = None
    for attempt in range(10):
        connected.clear()
        status["rc"] = None
        try:
            client.connect(host, port, keepalive=30)
        except OSError as exc:
            last = repr(exc)
        else:
            client.loop_start()
            if connected.wait(timeout=10):
                break
            client.loop_stop()
            client.disconnect()
            last = f"CONNACK rc={status['rc']!r}"
        if attempt == 9:
            raise AssertionError(f"the MQTT session never opened; last attempt: {last}")
        time.sleep(min(2 * (attempt + 1), 15))

    def _settle():
        client.disconnect()
        client.loop_stop()

    ctx.on_cleanup(_settle)

    def _await(mid: int, what: str) -> None:
        ev = acks.setdefault(mid, threading.Event())
        assert ev.wait(timeout=15), f"the broker never acknowledged the {what}"

    for topic_filter, qos in want.items():
        rc, mid = client.subscribe(topic_filter, qos=qos)
        assert rc == mqtt.MQTT_ERR_SUCCESS, f"SUBSCRIBE {topic_filter!r} not sent: rc={rc!r}"
        _await(mid, f"subscription to {topic_filter!r}")
        assert granted[mid] == [qos], (
            f"SUBACK for {topic_filter!r} granted {granted[mid]!r}, requested [{qos}]"
        )

    subs, sizes = _listed_until(iot_data, client_id, want)
    assert all(n <= 1 for n in sizes), f"maxResults=1 but page sizes were {sizes!r}"
    assert len(subs) == len(want), (
        f"the paged listing returned {len(subs)} entries for {len(want)} filters: {subs!r}"
    )
    assert sorted(s["topicFilter"] for s in subs) == sorted(want), (
        f"the paged listing repeated or lost a filter: {[s['topicFilter'] for s in subs]!r}"
    )

    dropped = f"{root}/telemetry"
    rc, mid = client.unsubscribe(dropped)
    assert rc == mqtt.MQTT_ERR_SUCCESS, f"UNSUBSCRIBE {dropped!r} not sent: rc={rc!r}"
    _await(mid, f"unsubscribe from {dropped!r}")
    remaining = {f: q for f, q in want.items() if f != dropped}
    subs_after, _ = _listed_until(iot_data, client_id, remaining)
    assert dropped not in {s["topicFilter"] for s in subs_after}, (
        f"{dropped!r} is still listed after the client unsubscribed: {subs_after!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
