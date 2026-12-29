"""list-subscriptions-resubscribe-replaces-the-listed-qos."""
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

CHECK = "list-subscriptions-resubscribe-replaces-the-listed-qos"
GROUP = "client-subscriptions"
SERVICES = ["iot-data"]


def _absent_ok(call) -> None:
    """Teardown step; ResourceNotFoundException means the thing is already gone."""
    try:
        call()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _drop_device_cert(iot, cert_id: str, cert_arn: str, policy: str) -> None:
    """Detach, deactivate and delete the device certificate."""
    _absent_ok(lambda: iot.detach_policy(policyName=policy, target=cert_arn))
    _absent_ok(lambda: iot.update_certificate(certificateId=cert_id, newStatus="INACTIVE"))
    _absent_ok(lambda: iot.delete_certificate(certificateId=cert_id, forceDelete=True))


def _wipe(folder: str) -> None:
    """Remove the device key files and their directory."""
    for name in os.listdir(folder):
        os.remove(os.path.join(folder, name))
    os.rmdir(folder)


def _entries(iot_data, client_id: str) -> list[tuple[str, int]]:
    """Every (topicFilter, qos) entry listed for ``client_id``, duplicates kept, sorted."""
    rows: list[tuple[str, int]] = []
    token = None
    for _ in range(20):
        args = {"clientId": client_id, **({"nextToken": token} if token else {})}
        page = iot_data.list_subscriptions(**args)
        rows.extend((s["topicFilter"], s["qos"]) for s in page.get("subscriptions", []))
        token = page.get("nextToken")
        if not token:
            return sorted(rows)
    raise AssertionError("ListSubscriptions for one client kept returning tokens for 20 pages")


def _settled(iot_data, client_id: str, want: list[tuple[str, int]], budget_s: float = 45.0):
    """Poll the listing until it equals ``want`` exactly; raise quoting the last listing."""
    deadline = time.monotonic() + budget_s
    while True:
        rows = _entries(iot_data, client_id)
        if rows == want:
            return rows
        if time.monotonic() > deadline:
            raise AssertionError(f"ListSubscriptions settled on {rows!r}, expected {want!r}")
        time.sleep(1.5)


@tags("axis:happy-path", "cap:c6", "concern:data-plane", "dp:native", "plane:data")
def run(ctx) -> None:
    """Subscribing again to a filter a client already holds replaces that subscription:
    ListSubscriptions shows one entry at the newly granted QoS, and the other filter is unchanged.

    Reference: https://docs.aws.amazon.com/iot/latest/developerguide/mqtt.html
    """
    if importlib.util.find_spec("paho") is None:
        raise RequiredToolMissing(["paho"], "module")
    import paho.mqtt.client as mqtt

    iot = ctx.client("iot")
    iot_data = ctx.client("iot-data")
    client_id = ctx.unique_name("sim2real-iotdata-rsub-")
    upgraded = f"sim2real/{client_id}/meter/#"
    steady = f"sim2real/{client_id}/config"

    arn = f"arn:aws:iot:{ctx.region}:{ctx.account}"
    policy = ctx.unique_name("sim2real-iotdata-rsub-pol-")
    doc = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "iot:Connect", "Resource": f"{arn}:client/{client_id}"},
        {"Effect": "Allow", "Action": "iot:Subscribe",
         "Resource": f"{arn}:topicfilter/sim2real/{client_id}/*"},
    ]}
    iot.create_policy(policyName=policy, policyDocument=json.dumps(doc),
                      tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda: _absent_ok(lambda: iot.delete_policy(policyName=policy)))

    made = iot.create_keys_and_certificate(setAsActive=True)
    cert_id, cert_arn = made["certificateId"], made["certificateArn"]
    ctx.on_cleanup(lambda: _drop_device_cert(iot, cert_id, cert_arn, policy))
    iot.attach_policy(policyName=policy, target=cert_arn)

    folder = tempfile.mkdtemp(prefix="sim2real-iotdata-rsub-")
    ctx.on_cleanup(lambda: _wipe(folder))
    cert_file, key_file = os.path.join(folder, "c.pem"), os.path.join(folder, "k.pem")
    with open(cert_file, "w") as fh:
        fh.write(made["certificatePem"])
    with open(key_file, "w") as fh:
        fh.write(made["keyPair"]["PrivateKey"])

    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    tls.check_hostname = False
    tls.verify_mode = ssl.CERT_NONE
    tls.load_cert_chain(cert_file, key_file)
    host, port = ctx.endpoint_host(
        iot.describe_endpoint(endpointType="iot:Data-ATS")["endpointAddress"], 8883)

    opened = threading.Event()
    grants: dict[int, list[int]] = {}
    granted = threading.Condition()
    last_rc = {"rc": None}

    def on_connect(_c, _u, _flags, rc, _props=None):
        last_rc["rc"] = str(rc)
        if not rc.is_failure:
            opened.set()

    def on_subscribe(_c, _u, mid, codes, _props=None):
        with granted:
            grants[mid] = [int(c.value) for c in codes]
            granted.notify_all()

    device = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id=client_id,
                         clean_session=True, protocol=mqtt.MQTTv311)
    device.tls_set_context(tls)
    device.on_connect = on_connect
    device.on_subscribe = on_subscribe

    ctx.on_cleanup(lambda: _absent_ok(
        lambda: iot_data.delete_connection(clientId=client_id, cleanSession=True)))
    # Retried: a policy attached to a new certificate reaches the broker after a short delay.
    reason = None
    for attempt in range(10):
        opened.clear()
        try:
            device.connect(host, port, keepalive=30)
        except OSError as exc:
            reason = repr(exc)
        else:
            device.loop_start()
            if opened.wait(timeout=10):
                break
            device.loop_stop()
            device.disconnect()
            reason = f"CONNACK {last_rc['rc']!r}"
        if attempt == 9:
            raise AssertionError(f"the device's MQTT session never opened: {reason}")
        time.sleep(min(1.5 * (attempt + 1), 12))
    ctx.on_cleanup(device.loop_stop)
    ctx.on_cleanup(device.disconnect)

    def subscribe(topic_filter: str, qos: int) -> None:
        rc, mid = device.subscribe(topic_filter, qos=qos)
        assert rc == mqtt.MQTT_ERR_SUCCESS, f"SUBSCRIBE {topic_filter!r} not sent: {rc!r}"
        with granted:
            granted.wait_for(lambda: mid in grants, timeout=15)
        assert grants.get(mid) == [qos], (
            f"SUBACK for {topic_filter!r} at QoS {qos} granted {grants.get(mid)!r}"
        )

    subscribe(upgraded, 0)
    subscribe(steady, 1)
    before = _settled(iot_data, client_id, sorted([(upgraded, 0), (steady, 1)]))
    assert dict(before)[upgraded] == 0, f"first subscription listed as {before!r}"

    subscribe(upgraded, 1)
    after = _settled(iot_data, client_id, sorted([(upgraded, 1), (steady, 1)]))
    assert [f for f, _q in after].count(upgraded) == 1, (
        f"the re-subscribed filter is listed more than once: {after!r}"
    )

    subscribe(upgraded, 0)
    lowered = _settled(iot_data, client_id, sorted([(upgraded, 0), (steady, 1)]))
    assert dict(lowered) == {upgraded: 0, steady: 1}, (
        f"after re-subscribing at QoS 0 the listing is {lowered!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
