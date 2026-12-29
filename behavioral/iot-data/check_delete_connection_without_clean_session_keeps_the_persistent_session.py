"""delete-connection-without-clean-session-keeps-the-persistent-session."""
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

CHECK = "delete-connection-without-clean-session-keeps-the-persistent-session"
GROUP = "connection-management"
SERVICES = ["iot-data"]


def _ignore_not_found(call) -> None:
    """Teardown step; only ResourceNotFoundException is treated as already removed."""
    try:
        call()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _remove_certificate(iot, cert_id: str, cert_arn: str, policy: str) -> None:
    """Detach the policy, mark the certificate INACTIVE and delete it."""
    _ignore_not_found(lambda: iot.detach_policy(policyName=policy, target=cert_arn))
    _ignore_not_found(lambda: iot.update_certificate(certificateId=cert_id, newStatus="INACTIVE"))
    _ignore_not_found(lambda: iot.delete_certificate(certificateId=cert_id, forceDelete=True))


def _purge_folder(folder: str) -> None:
    """Delete the key files written for the device, then the folder."""
    for name in os.listdir(folder):
        os.remove(os.path.join(folder, name))
    os.rmdir(folder)


def _held(iot_data, client_id: str) -> dict[str, int]:
    """{topicFilter: qos} the broker lists for ``client_id``, across every page."""
    out: dict[str, int] = {}
    token = None
    for _ in range(20):
        page = iot_data.list_subscriptions(clientId=client_id,
                                           **({"nextToken": token} if token else {}))
        out.update({s["topicFilter"]: s["qos"] for s in page.get("subscriptions", [])})
        token = page.get("nextToken")
        if not token:
            return out
    raise AssertionError("ListSubscriptions kept paging for one client past 20 pages")


def _wait_for(read, ok, label: str, budget_s: float = 45.0):
    """Re-run ``read`` until ``ok`` accepts its result; raise with ``label`` and the last one."""
    deadline = time.monotonic() + budget_s
    while True:
        seen = read()
        if ok(seen):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"{label}: not reached within {budget_s:.0f}s, last {seen!r}")
        time.sleep(1.5)


@tags("axis:happy-path", "cap:c6", "concern:data-plane", "dp:native", "plane:data")
def run(ctx) -> None:
    """DeleteConnection without cleanSession closes a persistent-session client's socket but keeps
    its session: the filters stay listed and a reconnect reports the session as present.

    Reference: https://docs.aws.amazon.com/iot/latest/developerguide/mqtt.html
    """
    if importlib.util.find_spec("paho") is None:
        raise RequiredToolMissing(["paho"], "module")
    import paho.mqtt.client as mqtt

    iot = ctx.client("iot")
    iot_data = ctx.client("iot-data")
    client_id = ctx.unique_name("sim2real-iotdata-dcon-")
    want = {f"sim2real/{client_id}/valve/+": 1}

    arn = f"arn:aws:iot:{ctx.region}:{ctx.account}"
    policy = ctx.unique_name("sim2real-iotdata-dcon-pol-")
    body = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "iot:Connect", "Resource": f"{arn}:client/{client_id}"},
        {"Effect": "Allow", "Action": "iot:Subscribe",
         "Resource": f"{arn}:topicfilter/sim2real/{client_id}/*"},
    ]}
    iot.create_policy(policyName=policy, policyDocument=json.dumps(body),
                      tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda: _ignore_not_found(lambda: iot.delete_policy(policyName=policy)))

    keys = iot.create_keys_and_certificate(setAsActive=True)
    cert_id, cert_arn = keys["certificateId"], keys["certificateArn"]
    ctx.on_cleanup(lambda: _remove_certificate(iot, cert_id, cert_arn, policy))
    iot.attach_policy(policyName=policy, target=cert_arn)

    folder = tempfile.mkdtemp(prefix="sim2real-iotdata-dcon-")
    ctx.on_cleanup(lambda: _purge_folder(folder))
    crt, pkey = os.path.join(folder, "device.crt"), os.path.join(folder, "device.pem")
    with open(crt, "w") as fh:
        fh.write(keys["certificatePem"])
    with open(pkey, "w") as fh:
        fh.write(keys["keyPair"]["PrivateKey"])
    host, port = ctx.endpoint_host(
        iot.describe_endpoint(endpointType="iot:Data-ATS")["endpointAddress"], 8883)

    ctx.on_cleanup(lambda: _ignore_not_found(
        lambda: iot_data.delete_connection(clientId=client_id, cleanSession=True)))

    def open_session():
        """Connect a persistent-session client; return it, its state and its subscribe call."""
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        tls.check_hostname = False
        tls.verify_mode = ssl.CERT_NONE
        tls.load_cert_chain(crt, pkey)
        state = {"rc": None, "present": None, "dropped": threading.Event(),
                 "up": threading.Event(), "acks": {}}
        acked = threading.Condition()

        def on_connect(_c, _u, flags, rc, _props=None):
            state["rc"] = str(rc)
            if not rc.is_failure:
                state["present"] = bool(flags.session_present)
                state["up"].set()

        def on_disconnect(_c, _u, _flags, _rc, _props=None):
            state["dropped"].set()

        def on_subscribe(_c, _u, mid, codes, _props=None):
            with acked:
                state["acks"][mid] = [int(c.value) for c in codes]
                acked.notify_all()

        cl = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id=client_id,
                         clean_session=False, protocol=mqtt.MQTTv311)
        cl.tls_set_context(tls)
        # A broker-side close must not be followed by an automatic reconnect inside the check.
        cl.reconnect_delay_set(min_delay=120, max_delay=240)
        cl.on_connect, cl.on_disconnect, cl.on_subscribe = on_connect, on_disconnect, on_subscribe
        # Retried: a policy just attached to a new certificate reaches the broker after a moment.
        note = None
        for attempt in range(10):
            state["up"].clear()
            try:
                cl.connect(host, port, keepalive=30)
            except OSError as exc:
                note = repr(exc)
            else:
                cl.loop_start()
                if state["up"].wait(timeout=10):
                    break
                cl.loop_stop()
                cl.disconnect()
                note = f"CONNACK {state['rc']!r}"
            if attempt == 9:
                raise AssertionError(f"the persistent-session client never connected: {note}")
            time.sleep(min(1.5 * (attempt + 1), 12))
        # Only a close after the accepted CONNACK counts; a refused attempt's close is forgotten.
        state["dropped"].clear()

        def subscribe(topic_filter: str, qos: int) -> None:
            rc, mid = cl.subscribe(topic_filter, qos=qos)
            assert rc == mqtt.MQTT_ERR_SUCCESS, f"SUBSCRIBE {topic_filter!r} not sent: {rc!r}"
            with acked:
                acked.wait_for(lambda: mid in state["acks"], timeout=15)
            assert state["acks"].get(mid) == [qos], (
                f"SUBACK for {topic_filter!r} granted {state['acks'].get(mid)!r}, asked [{qos}]"
            )

        return cl, state, subscribe

    first, first_state, first_sub = open_session()
    ctx.on_cleanup(first.loop_stop)
    for topic_filter, qos in want.items():
        first_sub(topic_filter, qos)
    _wait_for(lambda: _held(iot_data, client_id), lambda v: v == want,
              "ListSubscriptions showing the connected client's filter")

    assert first_state["up"].is_set() and not first_state["dropped"].is_set(), (
        "the persistent-session client lost its connection before DeleteConnection was sent"
    )
    first_state["dropped"].clear()
    iot_data.delete_connection(clientId=client_id, cleanSession=False)
    assert first_state["dropped"].wait(timeout=30), (
        "DeleteConnection returned but the client's socket was never closed by the broker"
    )
    first.loop_stop()
    offline = _wait_for(lambda: iot_data.get_connection(clientId=client_id),
                        lambda v: v.get("connected") is False,
                        "GetConnection reporting the client offline")
    assert offline.get("connected") is False, f"GetConnection answered {offline!r}"
    kept = _held(iot_data, client_id)
    assert kept == want, (
        f"after DeleteConnection without cleanSession the session lists {kept!r}, expected {want!r}"
    )

    second, second_state, _ = open_session()
    ctx.on_cleanup(second.loop_stop)
    ctx.on_cleanup(second.disconnect)
    assert second_state["present"] is True, (
        f"reconnecting to the kept session reported session_present={second_state['present']!r}"
    )
    resumed = _held(iot_data, client_id)
    assert resumed == want, (
        f"the resumed session lists {resumed!r} without re-subscribing; expected {want!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
