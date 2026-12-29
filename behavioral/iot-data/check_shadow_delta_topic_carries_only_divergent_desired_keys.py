"""shadow-delta-topic-carries-only-divergent-desired-keys."""
from __future__ import annotations

import json
import os
import queue
import shutil
import ssl
import tempfile
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "shadow-delta-topic-carries-only-divergent-desired-keys"
GROUP = "device-shadow"
SERVICES = ["iot-data"]


def _teardown(undo, *not_found: str):
    """Cleanup wrapper: the named not-found codes mean already gone, anything else raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_certificate(iot, cert_id: str) -> None:
    """Deactivate first: an ACTIVE certificate cannot be deleted."""
    iot.update_certificate(certificateId=cert_id, newStatus="INACTIVE")
    for attempt in range(6):
        try:
            iot.delete_certificate(certificateId=cert_id)
            return
        except ClientError as exc:
            # a policy detach can take a moment to release the certificate
            if exc.response["Error"]["Code"] != "DeleteConflictException" or attempt == 5:
                raise
        time.sleep(2 ** attempt)


def _update(iot_data, thing: str, section: str, values: dict) -> int:
    """Write one shadow section over HTTPS and return the version the update produced."""
    body = json.dumps({"state": {section: values}}).encode()
    answer = json.loads(iot_data.update_thing_shadow(thingName=thing, payload=body)["payload"].read())
    return answer["version"]


def _device(ctx, mqtt, client_id, host, cert_path, key_path, inbox):
    """A certificate-authenticated MQTT 5 device session; a new policy can refuse early CONNECTs."""
    status: queue.Queue = queue.Queue()
    last = None
    for attempt in range(8):
        dev = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id=client_id, protocol=mqtt.MQTTv5)
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        tls.check_hostname = False
        tls.verify_mode = ssl.CERT_NONE
        tls.load_cert_chain(cert_path, key_path)
        dev.tls_set_context(tls)
        dev.on_connect = lambda _c, _u, _f, rc, _p: status.put(("connack", rc.value))
        dev.on_subscribe = lambda _c, _u, mid, rcs, _p: status.put(("suback", mid, [r.value for r in rcs]))
        dev.on_message = lambda _c, _u, msg: inbox.put(bytes(msg.payload))
        try:
            dev.connect(*ctx.endpoint_host(host, 8883), keepalive=60)
        except OSError as exc:
            last = f"socket error {exc!r}"
        else:
            dev.loop_start()
            try:
                got = status.get(timeout=20)
            except queue.Empty:
                got = ("connack", None)
            if got == ("connack", 0):
                return dev, status
            last = f"CONNACK {got!r}"
            dev.loop_stop()
            dev.disconnect()
        time.sleep(min(2 ** attempt, 15))
    raise AssertionError(f"device session never opened on the data endpoint: {last}")


def _next_delta(inbox, after_version: int, wait_s: float = 30.0) -> dict:
    """The first delta document newer than ``after_version``; QoS 1 redeliveries are skipped."""
    deadline = time.monotonic() + wait_s
    while time.monotonic() < deadline:
        try:
            doc = json.loads(inbox.get(timeout=1))
        except queue.Empty:
            continue
        if doc.get("version", -1) > after_version:
            return doc
    raise AssertionError(f"no delta newer than version {after_version} within {wait_s}s")


@tags(
    "axis:happy-path",
    "cap:c6",
    "concern:data-plane",
    "concern:representation",
    "dp:native",
    "plane:data",
)
def run(ctx) -> None:
    """A desired update over HTTPS publishes on the shadow's delta topic only the keys that differ
    from reported, at the update's version; an update that leaves desired matching publishes none.

    Reference: https://docs.aws.amazon.com/iot/latest/developerguide/device-shadow-mqtt.html#update-delta-pub-sub-topic
    """
    import paho.mqtt.client as mqtt

    iot = ctx.client("iot")
    iot_data = ctx.client("iot-data")
    thing = ctx.unique_name("sim2real-behav-delta-")
    client_id = f"{thing}-device"
    delta_topic = f"$aws/things/{thing}/shadow/update/delta"
    base = f"arn:aws:iot:{ctx.region}:{ctx.account}"

    policy_name = ctx.unique_name("sim2real-behav-delta-policy-")
    statements = [
        {"Effect": "Allow", "Action": "iot:Connect", "Resource": f"{base}:client/{client_id}"},
        {"Effect": "Allow", "Action": "iot:Subscribe", "Resource": f"{base}:topicfilter/{delta_topic}"},
        {"Effect": "Allow", "Action": "iot:Receive", "Resource": f"{base}:topic/{delta_topic}"},
    ]
    iot.create_policy(
        policyName=policy_name,
        policyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}),
        tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(
        _teardown(lambda p=policy_name: iot.delete_policy(policyName=p), "ResourceNotFoundException")
    )
    issued = iot.create_keys_and_certificate(setAsActive=True)
    cert_id = issued["certificateId"]
    ctx.on_cleanup(_teardown(lambda c=cert_id: _drop_certificate(iot, c), "ResourceNotFoundException"))
    iot.attach_policy(policyName=policy_name, target=issued["certificateArn"])
    ctx.on_cleanup(
        _teardown(
            lambda a=issued["certificateArn"]: iot.detach_policy(policyName=policy_name, target=a),
            "ResourceNotFoundException",
        )
    )
    tmp = tempfile.mkdtemp(prefix="sim2real-delta-")
    ctx.on_cleanup(lambda d=tmp: shutil.rmtree(d))
    cert_path = os.path.join(tmp, "thing.crt")
    key_path = os.path.join(tmp, "thing.key")
    with open(cert_path, "w") as fh:
        fh.write(issued["certificatePem"])
    with open(key_path, "w") as fh:
        fh.write(issued["keyPair"]["PrivateKey"])
    host = iot.describe_endpoint(endpointType="iot:Data-ATS")["endpointAddress"]

    ctx.on_cleanup(
        _teardown(lambda t=thing: iot_data.delete_thing_shadow(thingName=t), "ResourceNotFoundException")
    )
    reported_version = _update(iot_data, thing, "reported", {"mode": "eco", "fan": 2})

    inbox: queue.Queue = queue.Queue()
    device, status = _device(ctx, mqtt, client_id, host, cert_path, key_path, inbox)
    ctx.on_cleanup(device.loop_stop)
    ctx.on_cleanup(device.disconnect)
    _rc, mid = device.subscribe(delta_topic, qos=1)
    try:
        suback = status.get(timeout=20)
    except queue.Empty:
        suback = None
    assert suback == ("suback", mid, [1]), f"SUBACK for the delta topic: {suback!r}"

    fan_version = _update(iot_data, thing, "desired", {"mode": "eco", "fan": 3})
    first = _next_delta(inbox, reported_version)
    assert (first["version"], first["state"]) == (fan_version, {"fan": 3}), (
        f"delta after desired fan=3 (version {fan_version}): version={first.get('version')!r} "
        f"state={first.get('state')!r}, expected only the diverging key"
    )

    matching_version = _update(iot_data, thing, "desired", {"fan": 2})
    boost_version = _update(iot_data, thing, "desired", {"mode": "boost"})
    assert fan_version < matching_version < boost_version, (
        f"shadow versions did not advance per update: {fan_version}, {matching_version}, {boost_version}"
    )
    following = _next_delta(inbox, fan_version)
    assert (following["version"], following["state"]) == (boost_version, {"mode": "boost"}), (
        f"next delta after the matching update (version {matching_version}) must be the boost "
        f"update's (version {boost_version}): version={following.get('version')!r} "
        f"state={following.get('state')!r}"
    )

    stored = json.loads(iot_data.get_thing_shadow(thingName=thing)["payload"].read())
    assert stored["state"].get("delta") == {"mode": "boost"}, (
        f"GetThingShadow delta: {stored['state'].get('delta')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
