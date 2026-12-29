"""retained-message-replayed-to-late-subscriber-until-cleared."""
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

CHECK = "retained-message-replayed-to-late-subscriber-until-cleared"
GROUP = "retained-messages"
SERVICES = ["iot-data"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _retire_certificate(iot, cert_id: str) -> None:
    """A certificate is deleted only once it is INACTIVE."""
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


def _clear_if_retained(iot_data, topic: str) -> None:
    """An empty retained publish removes the topic's retained message, if one is still stored."""
    try:
        iot_data.get_retained_message(topic=topic)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    iot_data.publish(topic=topic, qos=1, retain=True, payload=b"")


def _connect(ctx, mqtt, client_id: str, host: str, cert_path: str, key_path: str, inbox):
    """An MQTT 5 session over mutual TLS; a policy just attached may refuse the first CONNECTs."""
    acks: queue.Queue = queue.Queue()
    last = None
    for attempt in range(8):
        client = mqtt.Client(
            mqtt.CallbackAPIVersion.VERSION2, client_id=client_id, protocol=mqtt.MQTTv5
        )
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        tls.check_hostname = False
        tls.verify_mode = ssl.CERT_NONE
        tls.load_cert_chain(cert_path, key_path)
        client.tls_set_context(tls)
        client.on_connect = lambda _c, _u, _f, rc, _p: acks.put(("connack", rc.value))
        client.on_subscribe = lambda _c, _u, mid, codes, _p: acks.put(
            ("suback", mid, [c.value for c in codes])
        )
        client.on_message = lambda _c, _u, msg: inbox.put(msg)
        try:
            client.connect(*ctx.endpoint_host(host, 8883), keepalive=60)
        except OSError as exc:
            last = f"socket error {exc!r}"
        else:
            client.loop_start()
            try:
                kind, rc = acks.get(timeout=20)
            except queue.Empty:
                kind, rc = None, None
            if kind == "connack" and rc == 0:
                return client, acks
            last = f"CONNACK reason {rc!r}"
            client.loop_stop()
            client.disconnect()
        time.sleep(min(2 ** attempt, 15))
    raise AssertionError(f"MQTT session to the account's data endpoint never opened: {last}")


def _suback(acks, mid: int) -> list:
    """The reason codes of the SUBACK answering subscribe ``mid``."""
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        try:
            event = acks.get(timeout=1)
        except queue.Empty:
            continue
        if event[0] == "suback" and event[1] == mid:
            return event[2]
    raise AssertionError(f"no SUBACK arrived for subscribe mid {mid!r} within 20s")


def _next_on(inbox, topic: str, wait_s: float = 30.0):
    """The next first-delivery message the session receives on ``topic``."""
    deadline = time.monotonic() + wait_s
    while time.monotonic() < deadline:
        try:
            msg = inbox.get(timeout=1)
        except queue.Empty:
            continue
        # a QoS 1 redelivery carries DUP and repeats a message already seen
        if msg.topic == topic and not msg.dup:
            return msg
    raise AssertionError(f"nothing arrived on {topic!r} within {wait_s}s")


@tags(
    "axis:happy-path",
    "cap:c6",
    "concern:data-plane",
    "concern:representation",
    "dp:native",
    "plane:data",
)
def run(ctx) -> None:
    """A retained HTTPS publish reaches a later MQTT 5 subscriber flagged retained, with its user
    property; once an empty retained publish clears it, a fresh subscription gets live traffic only.

    Reference: https://docs.aws.amazon.com/iot/latest/developerguide/mqtt.html#mqtt-retain
    """
    import paho.mqtt.client as mqtt

    iot = ctx.client("iot")
    iot_data = ctx.client("iot-data")
    client_id = ctx.unique_name("sim2real-behav-retsub-")
    topic = f"sim2real/{client_id}/setpoint"
    resource = f"arn:aws:iot:{ctx.region}:{ctx.account}"

    policy_name = ctx.unique_name("sim2real-behav-retsub-policy-")
    document = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "iot:Connect", "Resource": f"{resource}:client/{client_id}"},
            {"Effect": "Allow", "Action": "iot:Subscribe", "Resource": f"{resource}:topicfilter/{topic}"},
            {"Effect": "Allow", "Action": "iot:Receive", "Resource": f"{resource}:topic/{topic}"},
        ],
    }
    iot.create_policy(
        policyName=policy_name,
        policyDocument=json.dumps(document),
        tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(
        _teardown(lambda n=policy_name: iot.delete_policy(policyName=n), "ResourceNotFoundException")
    )
    keys = iot.create_keys_and_certificate(setAsActive=True)
    cert_id = keys["certificateId"]
    ctx.on_cleanup(
        _teardown(lambda c=cert_id: _retire_certificate(iot, c), "ResourceNotFoundException")
    )
    iot.attach_policy(policyName=policy_name, target=keys["certificateArn"])
    ctx.on_cleanup(
        _teardown(
            lambda a=keys["certificateArn"]: iot.detach_policy(policyName=policy_name, target=a),
            "ResourceNotFoundException",
        )
    )
    workdir = tempfile.mkdtemp(prefix="sim2real-retsub-")
    ctx.on_cleanup(lambda d=workdir: shutil.rmtree(d))
    cert_path = os.path.join(workdir, "device.pem")
    key_path = os.path.join(workdir, "device.key")
    with open(cert_path, "w") as fh:
        fh.write(keys["certificatePem"])
    with open(key_path, "w") as fh:
        fh.write(keys["keyPair"]["PrivateKey"])
    host = iot.describe_endpoint(endpointType="iot:Data-ATS")["endpointAddress"]

    retained_body = f"setpoint-21.5-{client_id}".encode()
    ctx.on_cleanup(lambda t=topic: _clear_if_retained(iot_data, t))
    iot_data.publish(
        topic=topic,
        qos=1,
        retain=True,
        payload=retained_body,
        userProperties=[{"source": "http-publish"}],
    )

    inbox: queue.Queue = queue.Queue()
    client, acks = _connect(ctx, mqtt, client_id, host, cert_path, key_path, inbox)
    ctx.on_cleanup(client.loop_stop)
    ctx.on_cleanup(client.disconnect)

    _rc, mid = client.subscribe(topic, qos=1)
    codes = _suback(acks, mid)
    assert codes == [1], f"subscribe to the policy's own filter: SUBACK reason codes {codes!r}"
    replayed = _next_on(inbox, topic)
    assert bytes(replayed.payload) == retained_body, (
        f"late subscriber got payload {bytes(replayed.payload)!r}, expected {retained_body!r}"
    )
    assert replayed.retain is True, f"replayed retained message carried retain={replayed.retain!r}"
    props = list(getattr(replayed.properties, "UserProperty", []) or [])
    assert ("source", "http-publish") in props, f"user properties on the replay: {props!r}"

    iot_data.publish(topic=topic, qos=1, retain=True, payload=b"")
    gone = None
    for attempt in range(8):
        try:
            iot_data.get_retained_message(topic=topic)
        except ClientError as exc:
            gone = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
            break
        time.sleep(min(2 ** attempt, 10))
    assert gone == ("ResourceNotFoundException", "Retained message not found"), (
        f"GetRetainedMessage after the empty retained publish: {gone!r}"
    )
    # The empty retained publish is itself delivered live to the open subscription.
    cleared = _next_on(inbox, topic)
    assert bytes(cleared.payload) == b"", f"the clearing publish arrived as {bytes(cleared.payload)!r}"

    client.unsubscribe(topic)
    _rc, mid = client.subscribe(topic, qos=1)
    codes = _suback(acks, mid)
    assert codes == [1], f"re-subscribe: SUBACK reason codes {codes!r}"
    live_body = f"live-{client_id}".encode()
    iot_data.publish(topic=topic, qos=1, payload=live_body)
    first = _next_on(inbox, topic)
    assert (bytes(first.payload), first.retain) == (live_body, False), (
        "after clearing, the first message on a fresh subscription must be the live publish, got "
        f"payload={bytes(first.payload)!r} retain={first.retain!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
