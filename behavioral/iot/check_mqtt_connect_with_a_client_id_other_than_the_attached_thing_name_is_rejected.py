"""mqtt-connect-with-a-client-id-other-than-the-attached-thing-name-is-rejected."""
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

CHECK = "mqtt-connect-with-a-client-id-other-than-the-attached-thing-name-is-rejected"
GROUP = "thing-policy-variables"
SERVICES = ["iot"]

# Consecutive refusals required before a refused CONNECT is believed.
_REFUSALS = 3


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes are swallowed."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _resolvable(ctx, host: str, port: int) -> str:
    """The published data host once it resolves; a newly described endpoint can lag in DNS."""
    last = None
    for _ in range(25):
        try:
            socket.getaddrinfo(*ctx.endpoint_host(host, port))
            return host
        except OSError as exc:
            last = exc
            time.sleep(2)
    raise AssertionError(f"the published data endpoint never resolved: {last!r}")


def _retire_certificate(iot, cert_id: str, cert_arn: str, policy: str, thing: str) -> None:
    """Detach the thing and policy, then deactivate and delete the certificate."""
    for undo in (lambda: iot.detach_thing_principal(thingName=thing, principal=cert_arn),
                 lambda: iot.detach_policy(policyName=policy, target=cert_arn)):
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
    iot.update_certificate(certificateId=cert_id, newStatus="INACTIVE")
    iot.delete_certificate(certificateId=cert_id, forceDelete=True)


def _try_connect(ctx, host: str, cert_path: str, key_path: str, client_id: str) -> dict:
    """One MQTT 3.1.1 CONNECT over mutual TLS; reports the CONNACK code or how it ended."""
    import paho.mqtt.client as mqtt

    outcome = {"rc": None, "closed": False, "error": None}
    done, dropped = threading.Event(), threading.Event()

    def on_connect(_c, _u, _flags, rc):
        outcome["rc"] = int(rc)
        done.set()

    def on_disconnect(_c, _u, _rc):
        outcome["closed"] = True
        done.set()
        dropped.set()

    client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION1, client_id=client_id, clean_session=True)
    client.tls_set(certfile=cert_path, keyfile=key_path, tls_version=ssl.PROTOCOL_TLS_CLIENT)
    client.reconnect_delay_set(min_delay=600, max_delay=600)
    client.on_connect = on_connect
    client.on_disconnect = on_disconnect
    try:
        client.connect(*ctx.endpoint_host(host, 8883), keepalive=30)
        client.loop_start()
        done.wait(timeout=20)
        if outcome["rc"] == 0:
            # A refusal can follow an accepted CONNACK; give a drop a moment to arrive.
            dropped.wait(timeout=2)
    except (OSError, ssl.SSLError) as exc:
        outcome["error"] = type(exc).__name__
    seen = dict(outcome)
    client.on_disconnect = None
    client.loop_stop()
    try:
        client.disconnect()
    except OSError:
        pass
    return seen


def _accepted(outcome: dict) -> bool:
    return outcome["rc"] == 0 and not outcome["closed"] and outcome["error"] is None


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:native",
      "plane:data")
def run(ctx) -> None:
    """A Connect policy naming client/${iot:Connection.Thing.ThingName} admits the certificate's
    attached thing only under that thing's own name as client ID, and refuses any other ID.

    Reference: https://docs.aws.amazon.com/iot/latest/developerguide/thing-policy-variables.html
    """
    iot = ctx.client("iot")
    host = _resolvable(
        ctx, iot.describe_endpoint(endpointType="iot:Data-ATS")["endpointAddress"], 8883)

    thing = ctx.unique_name("sim2real-thingvar-")
    iot.create_thing(thingName=thing)
    ctx.on_cleanup(_teardown(lambda: iot.delete_thing(thingName=thing), "ResourceNotFoundException"))

    policy = ctx.unique_name("sim2real-thingvar-pol-")
    iot.create_policy(
        policyName=policy,
        policyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Action": "iot:Connect",
                "Resource": f"arn:aws:iot:{ctx.region}:{ctx.account}:client/"
                            "${iot:Connection.Thing.ThingName}",
            }],
        }),
        tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: iot.delete_policy(policyName=policy), "ResourceNotFoundException"))

    cert = iot.create_keys_and_certificate(setAsActive=True)
    cert_id, cert_arn = cert["certificateId"], cert["certificateArn"]
    ctx.on_cleanup(_teardown(lambda: _retire_certificate(iot, cert_id, cert_arn, policy, thing),
                             "ResourceNotFoundException"))
    iot.attach_policy(policyName=policy, target=cert_arn)
    iot.attach_thing_principal(thingName=thing, principal=cert_arn)

    principals = iot.list_thing_principals(thingName=thing)["principals"]
    assert principals == [cert_arn], f"the thing's principals were {len(principals)} entries, expected 1"

    workdir = tempfile.mkdtemp(prefix="sim2real-thingvar-")
    ctx.on_cleanup(lambda: shutil.rmtree(workdir, ignore_errors=True))
    cert_path, key_path = os.path.join(workdir, "cert.pem"), os.path.join(workdir, "key.pem")
    with open(cert_path, "w") as fh:
        fh.write(cert["certificatePem"])
    with open(key_path, "w") as fh:
        fh.write(cert["keyPair"]["PrivateKey"])

    # Policy and thing attachment reach the broker eventually; the thing-named CONNECT is the barrier.
    control = None
    for attempt in range(10):
        control = _try_connect(ctx, host, cert_path, key_path, thing)
        if _accepted(control):
            break
        time.sleep(min(2 ** attempt, 10))
    assert control is not None and _accepted(control), (
        f"CONNECT with the attached thing's name as client ID was never accepted: {control!r}"
    )

    other = f"{thing}-other"
    refusals = [_try_connect(ctx, host, cert_path, key_path, other) for _ in range(_REFUSALS)]
    for outcome in refusals:
        assert not _accepted(outcome), (
            f"CONNECT with client ID {other!r}, not the attached thing's name, was accepted: "
            f"{refusals!r}"
        )
        assert outcome["rc"] in (None, 5) and (outcome["closed"] or outcome["error"]), (
            f"the refused CONNECT ended as {outcome!r}; expected the broker to drop the connection "
            "or answer CONNACK 5 (not authorised)"
        )

    again = _try_connect(ctx, host, cert_path, key_path, thing)
    assert _accepted(again), (
        f"after the refusals the thing-named CONNECT with the same certificate ended as {again!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
