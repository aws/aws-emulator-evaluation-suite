"""offline-persistent-session-subscriptions-stay-listed-until-session-cleaned."""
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

CHECK = "offline-persistent-session-subscriptions-stay-listed-until-session-cleaned"
GROUP = "client-subscriptions"
SERVICES = ["iot-data"]

UNKNOWN_CLIENT = "The client ID is not found. Verify that the client is connected and try again"


def _only_missing(call) -> None:
    """Run a teardown call; a ResourceNotFoundException means it is already gone."""
    try:
        call()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _retire_cert(iot, cert_id: str, cert_arn: str, policy: str) -> None:
    """Detach the policy, set the certificate INACTIVE and delete it."""
    _only_missing(lambda: iot.detach_policy(policyName=policy, target=cert_arn))
    _only_missing(lambda: iot.update_certificate(certificateId=cert_id, newStatus="INACTIVE"))
    _only_missing(lambda: iot.delete_certificate(certificateId=cert_id, forceDelete=True))


def _remove_dir(folder: str) -> None:
    """Delete the key material written for the device and its directory."""
    for name in os.listdir(folder):
        os.remove(os.path.join(folder, name))
    os.rmdir(folder)


def _filters(iot_data, client_id: str) -> dict[str, int]:
    """{topicFilter: qos} of every subscription the broker holds for ``client_id``."""
    held: dict[str, int] = {}
    token = None
    for _ in range(20):
        args = {"clientId": client_id}
        if token:
            args["nextToken"] = token
        page = iot_data.list_subscriptions(**args)
        for sub in page.get("subscriptions", []):
            held[sub["topicFilter"]] = sub["qos"]
        token = page.get("nextToken")
        if not token:
            return held
    raise AssertionError("ListSubscriptions for one client was still paging after 20 pages")


def _until(read, accept, what: str, budget_s: float = 45.0):
    """Repeat ``read()`` until ``accept`` holds for its value; raise naming ``what`` otherwise."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if accept(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never held within {budget_s:.0f}s; last read {value!r}")
        time.sleep(1.5)


def _subs_or_refusal(iot_data, client_id: str):
    """The client's filters, or the (code, message) ListSubscriptions refuses with."""
    try:
        return _filters(iot_data, client_id)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")


@tags("axis:happy-path", "cap:c6", "concern:data-plane", "dp:native", "plane:data")
def run(ctx) -> None:
    """A persistent session's filters stay listed with their QoS after its client disconnects,
    while a clean session's vanish at once; DeleteConnection with cleanSession drops the rest.

    Reference: https://docs.aws.amazon.com/iot/latest/developerguide/mqtt.html
    """
    if importlib.util.find_spec("paho") is None:
        raise RequiredToolMissing(["paho"], "module")
    import paho.mqtt.client as mqtt

    iot = ctx.client("iot")
    iot_data = ctx.client("iot-data")
    stem = ctx.unique_name("sim2real-iotdata-offl-")
    kept_id, clean_id = f"{stem}-kept", f"{stem}-clean"
    root = f"sim2real/{stem}"
    want = {f"{root}/orders": 1, f"{root}/+/state": 0}

    arn = f"arn:aws:iot:{ctx.region}:{ctx.account}"
    policy = ctx.unique_name("sim2real-iotdata-offl-pol-")
    statements = [
        {"Effect": "Allow", "Action": "iot:Connect",
         "Resource": [f"{arn}:client/{kept_id}", f"{arn}:client/{clean_id}"]},
        {"Effect": "Allow", "Action": "iot:Subscribe", "Resource": f"{arn}:topicfilter/{root}/*"},
    ]
    iot.create_policy(policyName=policy,
                      policyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}),
                      tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda: _only_missing(lambda: iot.delete_policy(policyName=policy)))

    cert = iot.create_keys_and_certificate(setAsActive=True)
    cid, carn = cert["certificateId"], cert["certificateArn"]
    ctx.on_cleanup(lambda: _retire_cert(iot, cid, carn, policy))
    iot.attach_policy(policyName=policy, target=carn)

    folder = tempfile.mkdtemp(prefix="sim2real-iotdata-offl-")
    pem = os.path.join(folder, "cert.pem")
    key = os.path.join(folder, "private.key")
    ctx.on_cleanup(lambda: _remove_dir(folder))
    with open(pem, "w") as fh:
        fh.write(cert["certificatePem"])
    with open(key, "w") as fh:
        fh.write(cert["keyPair"]["PrivateKey"])

    host, port = ctx.endpoint_host(
        iot.describe_endpoint(endpointType="iot:Data-ATS")["endpointAddress"], 8883)

    def session(client_id: str, clean: bool):
        """An open MQTT 3.1.1 session for ``client_id`` with the given clean-session flag."""
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        tls.check_hostname = False
        tls.verify_mode = ssl.CERT_NONE
        tls.load_cert_chain(pem, key)
        up = threading.Event()
        acked: dict[int, list[int]] = {}
        got_ack = threading.Condition()
        seen = {"rc": None}

        def on_connect(_c, _u, _flags, rc, _props=None):
            seen["rc"] = str(rc)
            if not rc.is_failure:
                up.set()

        def on_subscribe(_c, _u, mid, codes, _props=None):
            with got_ack:
                acked[mid] = [int(c.value) for c in codes]
                got_ack.notify_all()

        cl = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id=client_id,
                         clean_session=clean, protocol=mqtt.MQTTv311)
        cl.tls_set_context(tls)
        cl.on_connect = on_connect
        cl.on_subscribe = on_subscribe
        # Retried: the fresh certificate's policy takes a moment to reach the broker.
        problem = None
        for attempt in range(10):
            up.clear()
            try:
                cl.connect(host, port, keepalive=30)
            except OSError as exc:
                problem = repr(exc)
            else:
                cl.loop_start()
                if up.wait(timeout=10):
                    break
                cl.loop_stop()
                cl.disconnect()
                problem = f"CONNACK {seen['rc']!r}"
            if attempt == 9:
                raise AssertionError(f"MQTT session for a test client never opened: {problem}")
            time.sleep(min(1.5 * (attempt + 1), 12))

        def subscribe(topic_filter: str, qos: int) -> None:
            rc, mid = cl.subscribe(topic_filter, qos=qos)
            assert rc == mqtt.MQTT_ERR_SUCCESS, f"SUBSCRIBE {topic_filter!r} not sent: {rc!r}"
            with got_ack:
                got_ack.wait_for(lambda: mid in acked, timeout=15)
            assert acked.get(mid) == [qos], (
                f"SUBACK for {topic_filter!r} granted {acked.get(mid)!r}, asked for [{qos}]"
            )

        return cl, subscribe

    # The kept session is removed with cleanSession, which also closes any socket still open.
    ctx.on_cleanup(lambda: _only_missing(
        lambda: iot_data.delete_connection(clientId=kept_id, cleanSession=True)))
    kept, kept_sub = session(kept_id, clean=False)
    ctx.on_cleanup(kept.loop_stop)
    ctx.on_cleanup(lambda: _only_missing(
        lambda: iot_data.delete_connection(clientId=clean_id, cleanSession=True)))
    clean, clean_sub = session(clean_id, clean=True)
    ctx.on_cleanup(clean.loop_stop)
    for topic_filter, qos in want.items():
        kept_sub(topic_filter, qos)
        clean_sub(topic_filter, qos)

    for client_id in (kept_id, clean_id):
        live = _until(lambda c=client_id: _filters(iot_data, c), lambda v: v == want,
                      f"ListSubscriptions of the connected {client_id[-5:]} client showing {want!r}")
        assert live == want, f"connected client lists {live!r}, subscribed {want!r}"

    kept.disconnect()
    clean.disconnect()
    kept.loop_stop()
    clean.loop_stop()

    offline = _until(lambda: iot_data.get_connection(clientId=kept_id),
                     lambda v: v.get("connected") is False,
                     "GetConnection reporting the persistent-session client offline")
    assert offline["clientId"] == kept_id, (
        f"GetConnection answered for clientId {offline.get('clientId')!r}, asked for the kept one"
    )
    stored = _filters(iot_data, kept_id)
    assert stored == want, (
        f"the offline persistent session lists {stored!r}; it subscribed to {want!r}"
    )

    gone = ("ResourceNotFoundException", UNKNOWN_CLIENT)
    dropped = _until(lambda: _subs_or_refusal(iot_data, clean_id), lambda v: v == gone,
                     "the clean session's subscriptions ending with its disconnect")
    assert dropped == gone, f"ListSubscriptions after a clean disconnect answered {dropped!r}"
    still = _filters(iot_data, kept_id)
    assert still == want, (
        f"after the clean session ended the persistent one lists {still!r}, expected {want!r}"
    )

    iot_data.delete_connection(clientId=kept_id, cleanSession=True)
    cleared = _until(lambda: _subs_or_refusal(iot_data, kept_id), lambda v: v == gone,
                     "DeleteConnection with cleanSession ending the stored session")
    assert cleared == gone, f"ListSubscriptions after the session was cleaned answered {cleared!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
