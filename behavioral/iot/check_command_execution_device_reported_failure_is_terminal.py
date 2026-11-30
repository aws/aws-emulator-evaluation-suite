"""command-execution-device-reported-failure-is-terminal."""
from __future__ import annotations

import importlib.util
import json
import os
import queue
import re
import ssl
import tempfile
import socket
import time
from datetime import datetime

from botocore.exceptions import ClientError

from fidelity_tests_runner import RequiredToolMissing

from behavioral_harness import tags

CHECK = "command-execution-device-reported-failure-is-terminal"
GROUP = "commands"
SERVICES = ["iot"]

_INSTRUCTION = {"valve": "close", "zone": 3}


def _await_resolution(host: str, port: int) -> None:
    """An account's data endpoint can take a few minutes to resolve after it is first described."""
    for attempt in range(10):
        try:
            socket.getaddrinfo(host, port)
            return
        except socket.gaierror:
            if attempt == 9:
                raise AssertionError(f"data endpoint {host!r} did not resolve") from None
            time.sleep(min(2 ** attempt, 60))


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
    """Deactivate then delete the certificate, waiting out a detach that is still settling."""
    iot.update_certificate(certificateId=cert_id, newStatus="INACTIVE")
    delay = 1.0
    for attempt in range(8):
        try:
            iot.delete_certificate(certificateId=cert_id, forceDelete=True)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "DeleteConflictException" or attempt == 7:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 8.0)


def _next(inbox: "queue.Queue", topic_suffix: str, timeout_s: float = 30.0) -> dict:
    """The JSON payload of the next message whose topic ends with ``topic_suffix``."""
    deadline = time.monotonic() + timeout_s
    while True:
        left = deadline - time.monotonic()
        if left <= 0:
            raise AssertionError(f"no message on a topic ending {topic_suffix!r} within {timeout_s:.0f}s")
        try:
            topic, payload = inbox.get(timeout=left)
        except queue.Empty:
            continue
        if topic.endswith(topic_suffix):
            return {"topic": topic, "body": json.loads(payload) if payload else {}}


@tags("axis:happy-path", "cap:c1", "cap:c6", "concern:data-plane", "dp:native", "plane:data")
def run(ctx) -> None:
    """A device that answers a command with FAILED and a status reason ends the execution FAILED:
    GetCommandExecution returns its reason, result and completion time, the device's FAILED listing
    holds it while its SUCCEEDED listing does not, and a later SUCCEEDED report is refused.

    Reference: https://docs.aws.amazon.com/iot/latest/developerguide/iot-remote-command-execution-start-monitor.html
    """
    missing = [m for m in ("paho",) if importlib.util.find_spec(m) is None]
    if missing:
        raise RequiredToolMissing(missing, "module")
    import paho.mqtt.client as mqtt

    iot = ctx.client("iot")
    thing = ctx.unique_name("sim2real-behav-cf-")
    # A thing takes no tags, so the marker rides as a registry attribute.
    thing_arn = iot.create_thing(
        thingName=thing, attributePayload={"attributes": {"sim2real": CHECK}})["thingArn"]
    ctx.on_cleanup(_teardown(lambda: iot.delete_thing(thingName=thing), "ResourceNotFoundException"))
    assert thing_arn == f"arn:aws:iot:{ctx.region}:{ctx.account}:thing/{thing}", (
        "CreateThing returned a thingArn that is not this account and Region's ARN for the new thing"
    )

    creds = iot.create_keys_and_certificate(setAsActive=True)
    cert_id, cert_arn = creds["certificateId"], creds["certificateArn"]
    ctx.on_cleanup(_teardown(lambda: _retire_certificate(iot, cert_id), "ResourceNotFoundException"))

    base = f"arn:aws:iot:{ctx.region}:{ctx.account}"
    prefix = f"$aws/commands/things/{thing}/executions"
    policy = ctx.unique_name("sim2real-behav-cf-pol-")
    iot.create_policy(
        policyName=policy,
        policyDocument=json.dumps({"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": "iot:Connect", "Resource": f"{base}:client/{thing}"},
            {"Effect": "Allow", "Action": "iot:Subscribe", "Resource": f"{base}:topicfilter/{prefix}/*"},
            {"Effect": "Allow", "Action": ["iot:Receive", "iot:Publish"], "Resource": f"{base}:topic/{prefix}/*"},
        ]}),
        tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: iot.delete_policy(policyName=policy), "ResourceNotFoundException"))
    iot.attach_policy(policyName=policy, target=cert_arn)
    ctx.on_cleanup(_teardown(lambda: iot.detach_policy(policyName=policy, target=cert_arn),
                             "ResourceNotFoundException"))
    iot.attach_thing_principal(thingName=thing, principal=cert_arn)
    ctx.on_cleanup(_teardown(lambda: iot.detach_thing_principal(thingName=thing, principal=cert_arn),
                             "ResourceNotFoundException"))

    command_id = ctx.unique_name("sim2real-behav-cf-cmd-")
    command_arn = iot.create_command(
        commandId=command_id,
        namespace="AWS-IoT",
        payload={"content": json.dumps(_INSTRUCTION).encode(), "contentType": "application/json"},
        tags=[{"Key": "sim2real", "Value": CHECK}],
    )["commandArn"]
    ctx.on_cleanup(_teardown(lambda: iot.delete_command(commandId=command_id), "ResourceNotFoundException"))
    assert command_arn == f"{base}:command/{command_id}", (
        "CreateCommand returned a commandArn that is not this account and Region's ARN for the new command"
    )

    host = iot.describe_endpoint(endpointType="iot:Data-ATS")["endpointAddress"]
    starter = ctx.client("iot-jobs-data", endpoint_url=ctx.endpoint_url(host))

    workdir = tempfile.mkdtemp(prefix="sim2real-cf-")
    cert_path, key_path = os.path.join(workdir, "device.pem"), os.path.join(workdir, "device.key")
    with open(cert_path, "w") as fh:
        fh.write(creds["certificatePem"])
    with open(key_path, "w") as fh:
        fh.write(creds["keyPair"]["PrivateKey"])
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    tls.check_hostname = False
    tls.verify_mode = ssl.CERT_NONE
    tls.load_cert_chain(cert_path, key_path)
    os.remove(cert_path)
    os.remove(key_path)
    os.rmdir(workdir)

    inbox: "queue.Queue" = queue.Queue()
    acks: "queue.Queue" = queue.Queue()
    device = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id=thing)
    device.tls_set_context(tls)
    device.on_connect = lambda c, u, f, rc, p=None: acks.put(("connack", rc.value))
    device.on_subscribe = lambda c, u, mid, codes, p=None: acks.put(("suback", [x.value for x in codes]))
    device.on_message = lambda c, u, msg: inbox.put((msg.topic, msg.payload))
    _await_resolution(*ctx.endpoint_host(host, 8883))
    device.connect(*ctx.endpoint_host(host, 8883), keepalive=30)
    device.loop_start()
    try:
        kind, rc = acks.get(timeout=20)
        assert (kind, rc) == ("connack", 0), f"the device's MQTT connect answered {(kind, rc)!r}"
        for topic in (f"{prefix}/+/request/json", f"{prefix}/+/response/accepted/json",
                      f"{prefix}/+/response/rejected/json"):
            device.subscribe(topic, qos=1)
            kind, granted = acks.get(timeout=20)
            assert kind == "suback" and granted == [1], f"subscribing to {topic!r} answered {granted!r}"

        execution_id = starter.start_command_execution(
            commandArn=command_arn, targetArn=thing_arn, executionTimeoutSeconds=300
        )["executionId"]
        ctx.on_cleanup(_teardown(
            lambda: iot.delete_command_execution(executionId=execution_id, targetArn=thing_arn),
            "ResourceNotFoundException"))
        assert re.fullmatch(r"[a-zA-Z0-9_-]{1,64}", execution_id), (
            f"StartCommandExecution returned an executionId of length {len(execution_id)} outside "
            "the documented pattern [a-zA-Z0-9_-]{1,64}"
        )

        request = _next(inbox, "/request/json")
        assert request["topic"] == f"{prefix}/{execution_id}/request/json", (
            f"the command arrived on {request['topic']!r}, not on this execution's request topic"
        )
        assert request["body"] == _INSTRUCTION, f"the device received {request['body']!r}"

        reason = {"reasonCode": "VALVE_JAMMED", "reasonDescription": "actuator stalled at 40 percent"}
        device.publish(f"{prefix}/{execution_id}/response/json", json.dumps({
            "status": "FAILED", "statusReason": reason, "result": {"position": {"s": "40"}},
        }), qos=1)
        accepted = _next(inbox, "/response/accepted/json")
        assert accepted["topic"] == f"{prefix}/{execution_id}/response/accepted/json", (
            f"the FAILED report was answered on {accepted['topic']!r}"
        )

        got = iot.get_command_execution(executionId=execution_id, targetArn=thing_arn, includeResult=True)
        assert got["status"] == "FAILED", f"GetCommandExecution status {got['status']!r}, expected FAILED"
        assert got.get("statusReason") == reason, f"statusReason read back as {got.get('statusReason')!r}"
        assert got.get("result") == {"position": {"S": "40"}}, f"result read back as {got.get('result')!r}"
        started, completed = got.get("startedAt"), got.get("completedAt")
        assert isinstance(started, datetime) and isinstance(completed, datetime), (
            f"startedAt {type(started).__name__} and completedAt {type(completed).__name__}, expected timestamps"
        )
        assert completed >= started, "the FAILED execution reports a completedAt earlier than its startedAt"

        device.publish(f"{prefix}/{execution_id}/response/json",
                       json.dumps({"status": "SUCCEEDED"}), qos=1)
        refused = _next(inbox, "/response/rejected/json")
        assert refused["topic"] == f"{prefix}/{execution_id}/response/rejected/json", (
            f"the late SUCCEEDED report was answered on {refused['topic']!r}"
        )
        expected_refusal = {
            "error": "TerminalStateReached",
            "errorMessage": "Command Execution status cannot be updated to SUCCEEDED since "
                            "execution has already completed with status FAILED.",
            "executionId": execution_id,
        }
        assert refused["body"] == expected_refusal, (
            f"the late SUCCEEDED report was refused with {refused['body']!r}, expected {expected_refusal!r}"
        )
    finally:
        device.loop_stop()
        device.disconnect()

    after = iot.get_command_execution(executionId=execution_id, targetArn=thing_arn)
    assert after["status"] == "FAILED", f"the refused update moved the status to {after['status']!r}"

    def listing(status: str) -> list:
        pages = iot.get_paginator("list_command_executions").paginate(
            targetArn=thing_arn, status=status, startedTimeFilter={"after": "2026-01-01T00:00"})
        return [e["executionId"] for page in pages for e in page["commandExecutions"]]

    # The listing is an index of the execution store, so it is polled until it converges.
    listed = listing("FAILED")
    for _ in range(20):
        if listed == [execution_id]:
            break
        time.sleep(2)
        listed = listing("FAILED")
    assert listed == [execution_id], f"the FAILED-filtered listing for the device held {listed!r}"
    # Read after the FAILED listing converged, so the index already holds the execution.
    succeeded = listing("SUCCEEDED")
    assert succeeded == [], f"the SUCCEEDED-filtered listing for the device held {succeeded!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
