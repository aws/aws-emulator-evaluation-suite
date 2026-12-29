"""list-subscriptions-rejects-unissued-next-token."""
from __future__ import annotations

import importlib.util
import json
import os
import re
import ssl
import tempfile
import threading
import time

from botocore.exceptions import ClientError

from fidelity_tests_runner import RequiredToolMissing

from behavioral_harness import tags

CHECK = "list-subscriptions-rejects-unissued-next-token"
GROUP = "client-subscriptions"
SERVICES = ["iot-data"]

# A continuation value of the documented string type that no ListSubscriptions call returned.
FORGED_TOKEN = "c2ltMnJlYWwtbmV2ZXItaXNzdWVkLXBhZ2U"
# The issued continuation value is padded base64 text.
ISSUED_TOKEN_SHAPE = re.compile(
    r"(?:[A-Za-z0-9+/]{4}){3,}(?:[A-Za-z0-9+/]{4}|[A-Za-z0-9+/]{3}=|[A-Za-z0-9+/]{2}==)")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(call) -> tuple[str, str]:
    """The (code, message) a call is refused with; an accepted call is a failure."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"the request was accepted: {answer.get('subscriptions')!r}")


def _retire_cert(iot, cert_id: str, cert_arn: str, policy: str) -> None:
    """Detach the policy, deactivate the certificate and delete it."""
    gone = "ResourceNotFoundException"
    _teardown(lambda: iot.detach_policy(policyName=policy, target=cert_arn), gone)()
    _teardown(lambda: iot.update_certificate(certificateId=cert_id, newStatus="INACTIVE"), gone)()
    _teardown(lambda: iot.delete_certificate(certificateId=cert_id, forceDelete=True), gone)()


def _held_filters(iot_data, client_id: str) -> dict[str, int]:
    """One unpaged read of the client's subscriptions as {topicFilter: qos}."""
    page = iot_data.list_subscriptions(clientId=client_id, maxResults=200)
    assert not page.get("nextToken"), f"two filters did not fit one 200-entry page: {page!r}"
    return {s["topicFilter"]: s["qos"] for s in page["subscriptions"]}


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:native",
      "plane:data")
def run(ctx) -> None:
    """ListSubscriptions refuses a nextToken it never issued with InvalidRequestException, while
    the token it did issue continues the listing and the client's subscriptions stay intact.

    Reference: https://docs.aws.amazon.com/iot/latest/apireference/API_iotdata_ListSubscriptions.html
    """
    if importlib.util.find_spec("paho") is None:
        raise RequiredToolMissing(["paho"], "module")
    from paho.mqtt import client as paho_client
    from paho.mqtt.enums import CallbackAPIVersion

    iot = ctx.client("iot")
    iot_data = ctx.client("iot-data")
    client_id = ctx.unique_name("sim2real-iotd-tok-")
    base = f"sim2real/tok/{client_id}"
    filters = {f"{base}/alpha": 1, f"{base}/beta": 0}

    arn_head = f"arn:aws:iot:{ctx.region}:{ctx.account}"
    policy = ctx.unique_name("sim2real-iotd-tok-pol-")
    statements = [
        {"Effect": "Allow", "Action": ["iot:Connect"],
         "Resource": [f"{arn_head}:client/{client_id}"]},
        {"Effect": "Allow", "Action": ["iot:Subscribe"],
         "Resource": [f"{arn_head}:topicfilter/{base}/*"]},
    ]
    iot.create_policy(policyName=policy,
                      policyDocument=json.dumps({"Version": "2012-10-17",
                                                 "Statement": statements}),
                      tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: iot.delete_policy(policyName=policy),
                             "ResourceNotFoundException"))

    issued = iot.create_keys_and_certificate(setAsActive=True)
    cert_id, cert_arn = issued["certificateId"], issued["certificateArn"]
    ctx.on_cleanup(lambda: _retire_cert(iot, cert_id, cert_arn, policy))
    iot.attach_policy(policyName=policy, target=cert_arn)

    scratch = tempfile.TemporaryDirectory(prefix="sim2real-iotd-tok-")
    ctx.on_cleanup(scratch.cleanup)
    pem = os.path.join(scratch.name, "client.crt")
    key = os.path.join(scratch.name, "client.key")
    with open(pem, "w") as out:
        out.write(issued["certificatePem"])
    with open(key, "w") as out:
        out.write(issued["keyPair"]["PrivateKey"])

    broker, port = ctx.endpoint_host(
        iot.describe_endpoint(endpointType="iot:Data-ATS")["endpointAddress"], 8883)
    tls = ssl.create_default_context()
    tls.check_hostname = False
    tls.verify_mode = ssl.CERT_NONE
    tls.load_cert_chain(certfile=pem, keyfile=key)

    session_up = threading.Event()
    suback: dict[int, list[int]] = {}
    suback_seen = threading.Condition()
    last_reason: list[object] = []

    def handle_connack(_cl, _ud, _flags, reason, _props):
        last_reason.append(reason)
        if not reason.is_failure:
            session_up.set()

    def handle_suback(_cl, _ud, mid, reasons, _props):
        with suback_seen:
            suback[mid] = [r.value for r in reasons]
            suback_seen.notify_all()

    mq = paho_client.Client(CallbackAPIVersion.VERSION2, client_id=client_id,
                            clean_session=True)
    mq.tls_set_context(tls)
    mq.on_connect = handle_connack
    mq.on_subscribe = handle_suback

    # A just-attached policy can take a few seconds to authorize CONNECT at the broker.
    opened = False
    for attempt in range(8):
        try:
            mq.connect(broker, port, keepalive=60)
        except OSError as exc:
            last_reason.append(repr(exc))
        else:
            mq.loop_start()
            if session_up.wait(timeout=10):
                opened = True
                break
            mq.loop_stop()
            mq.disconnect()
        time.sleep(min(1.5 * (attempt + 1), 10))
    assert opened, f"the MQTT connection was never accepted; outcomes {last_reason!r}"

    def close_session() -> None:
        mq.disconnect()
        mq.loop_stop()

    ctx.on_cleanup(close_session)

    for topic, qos in filters.items():
        rc, mid = mq.subscribe(topic, qos=qos)
        assert rc == paho_client.MQTT_ERR_SUCCESS, f"SUBSCRIBE {topic!r} failed to send: {rc!r}"
        with suback_seen:
            got = suback_seen.wait_for(lambda m=mid: m in suback, timeout=15)
        assert got, f"no SUBACK arrived for {topic!r}"
        assert suback[mid] == [qos], f"SUBACK for {topic!r} granted {suback[mid]!r}, not [{qos}]"

    # The broker's session view may trail the SUBACK briefly.
    deadline = time.monotonic() + 30
    while True:
        held = _held_filters(iot_data, client_id)
        if held == filters or time.monotonic() > deadline:
            break
        time.sleep(1)
    assert held == filters, f"ListSubscriptions showed {held!r}, expected {filters!r}"

    first = iot_data.list_subscriptions(clientId=client_id, maxResults=1)
    assert len(first["subscriptions"]) == 1, f"maxResults=1 returned {first['subscriptions']!r}"
    token = first.get("nextToken")
    assert isinstance(token, str) and token, f"one of two filters listed but no token: {first!r}"
    assert ISSUED_TOKEN_SHAPE.fullmatch(token), (
        f"the issued nextToken is not padded base64 of at least 16 characters: {token!r}"
    )
    assert token != FORGED_TOKEN, "the issued token equals the forged value"
    rest = iot_data.list_subscriptions(clientId=client_id, maxResults=1, nextToken=token)
    paged = {s["topicFilter"]: s["qos"] for s in first["subscriptions"] + rest["subscriptions"]}
    assert paged == filters, f"the issued token continued the listing to {paged!r}"

    refused = _refusal(lambda: iot_data.list_subscriptions(
        clientId=client_id, maxResults=1, nextToken=FORGED_TOKEN))
    assert refused == ("InvalidRequestException", "This nextToken isn't valid"), (
        f"an unissued nextToken was answered with {refused!r}"
    )

    # The issued token with its first character swapped is equally a value never issued.
    altered = ("B" if token[0] == "A" else "A") + token[1:]
    tampered = _refusal(lambda: iot_data.list_subscriptions(
        clientId=client_id, maxResults=1, nextToken=altered))
    assert tampered == ("InvalidRequestException", "This nextToken isn't valid"), (
        f"an altered nextToken was answered with {tampered!r}"
    )

    after = _held_filters(iot_data, client_id)
    assert after == filters, f"the refused page left the subscriptions as {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
