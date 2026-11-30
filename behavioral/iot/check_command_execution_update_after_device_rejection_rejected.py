"""command-execution-update-after-device-rejection-rejected."""
from __future__ import annotations

import importlib.util
import json
import queue
import re
import ssl
import tempfile
import socket
import time
from pathlib import Path

from botocore.exceptions import ClientError

from fidelity_tests_runner import RequiredToolMissing

from behavioral_harness import tags

CHECK = "command-execution-update-after-device-rejection-rejected"
GROUP = "commands"
SERVICES = ["iot"]

_REASON_CODE = "UNSUPPORTED_MODE"
_REASON_TEXT = "firmware does not offer the requested mode"
_TERMINAL = {"SUCCEEDED", "FAILED", "REJECTED", "TIMED_OUT"}
_STATUSES = ("CREATED", "IN_PROGRESS", "SUCCEEDED", "FAILED", "REJECTED", "TIMED_OUT")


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
    """A cleanup running ``undo()`` that raises on every error but the resource's not-found."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _retry_delete(undo, busy_code: str, attempts: int = 8) -> None:
    """Run a delete that AWS refuses with ``busy_code`` until a detach has propagated."""
    delay = 1.0
    for attempt in range(attempts):
        try:
            undo()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != busy_code or attempt == attempts - 1:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 8.0)


def _drop_certificate(iot, cert_id: str) -> None:
    iot.update_certificate(certificateId=cert_id, newStatus="INACTIVE")
    _retry_delete(lambda: iot.delete_certificate(certificateId=cert_id), "DeleteConflictException")


def _device_policy(region: str, account: str, thing: str) -> str:
    """Connect as the thing; receive its command requests and publish its responses."""
    base = f"arn:aws:iot:{region}:{account}"
    pfx = f"$aws/commands/things/{thing}/executions"
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "iot:Connect", "Resource": f"{base}:client/{thing}"},
            {"Effect": "Allow", "Action": "iot:Subscribe", "Resource": [
                f"{base}:topicfilter/{pfx}/+/request/json",
                f"{base}:topicfilter/{pfx}/+/response/accepted/json",
                f"{base}:topicfilter/{pfx}/+/response/rejected/json",
            ]},
            {"Effect": "Allow", "Action": "iot:Receive", "Resource": [
                f"{base}:topic/{pfx}/*/request/json",
                f"{base}:topic/{pfx}/*/response/accepted/json",
                f"{base}:topic/{pfx}/*/response/rejected/json",
            ]},
            {"Effect": "Allow", "Action": "iot:Publish",
             "Resource": f"{base}:topic/{pfx}/*/response/json"},
        ],
    })


def _next_message(inbox: queue.Queue, what: str, wait_s: float = 30.0):
    try:
        return inbox.get(timeout=wait_s)
    except queue.Empty:
        raise AssertionError(f"the device received no {what} within {wait_s:.0f}s") from None


def _listed(iot, thing_arn: str, status: str, after: str) -> dict:
    """Executions on this thing started after ``after`` that ListCommandExecutions files under
    ``status``, by id."""
    found: dict = {}
    kwargs = {"targetArn": thing_arn, "status": status, "maxResults": 100,
              "startedTimeFilter": {"after": after}}
    while True:
        page = iot.list_command_executions(**kwargs)
        for item in page["commandExecutions"]:
            found[item["executionId"]] = item
        if not page.get("nextToken"):
            return found
        kwargs["nextToken"] = page["nextToken"]


@tags("axis:rejection", "cap:c4", "cap:c6", "concern:data-plane", "concern:negative-classes", "dp:native",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """A REJECTED report from the device ends its command execution, which ListCommandExecutions
    files under REJECTED; a later SUCCEEDED report is refused on the rejected topic and changes nothing.

    Reference: https://docs.aws.amazon.com/iot/latest/developerguide/iot-remote-command-execution-start-monitor.html
    Reference: https://docs.aws.amazon.com/iot/latest/developerguide/commands-troubleshooting.html
    """
    missing = [m for m in ("paho",) if importlib.util.find_spec(m) is None]
    if missing:
        raise RequiredToolMissing(missing, "module")
    import paho.mqtt.client as mqtt

    iot = ctx.client("iot")
    endpoint = iot.describe_endpoint(endpointType="iot:Data-ATS")["endpointAddress"]
    jobs_data = ctx.client("iot-jobs-data", endpoint_url=ctx.endpoint_url(endpoint))

    thing = ctx.unique_name("sim2real-cmdrej-dev-")
    iot.create_thing(thingName=thing)
    ctx.on_cleanup(lambda: _retry_delete(lambda: iot.delete_thing(thingName=thing),
                                         "InvalidRequestException"))
    thing_arn = iot.describe_thing(thingName=thing)["thingArn"]

    keys = iot.create_keys_and_certificate(setAsActive=True)
    cert_id, cert_arn = keys["certificateId"], keys["certificateArn"]
    ctx.on_cleanup(lambda: _drop_certificate(iot, cert_id))

    policy = ctx.unique_name("sim2real-cmdrej-pol-")
    iot.create_policy(policyName=policy,
                      policyDocument=_device_policy(ctx.region, ctx.account, thing),
                      tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: iot.delete_policy(policyName=policy), "ResourceNotFoundException"))
    iot.attach_policy(policyName=policy, target=cert_arn)
    ctx.on_cleanup(_teardown(lambda: iot.detach_policy(policyName=policy, target=cert_arn),
                             "ResourceNotFoundException"))
    iot.attach_thing_principal(thingName=thing, principal=cert_arn)
    ctx.on_cleanup(_teardown(lambda: iot.detach_thing_principal(thingName=thing, principal=cert_arn),
                             "ResourceNotFoundException"))

    command_id = ctx.unique_name("sim2real-cmdrej-cmd-")
    command_arn = iot.create_command(
        commandId=command_id, namespace="AWS-IoT",
        payload={"content": b'{"mode":"eco"}', "contentType": "application/json"},
        tags=[{"Key": "sim2real", "Value": CHECK}],
    )["commandArn"]
    ctx.on_cleanup(_teardown(lambda: iot.delete_command(commandId=command_id),
                             "ResourceNotFoundException"))

    requests: queue.Queue = queue.Queue()
    verdicts: queue.Queue = queue.Queue()
    ready: queue.Queue = queue.Queue()
    topic_root = f"$aws/commands/things/{thing}/executions"

    def on_message(_c, _u, msg):
        (requests if msg.topic.endswith("/request/json") else verdicts).put(msg)

    device = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id=thing)
    device.on_connect = lambda _c, _u, _f, rc, _p: ready.put(("connack", rc))
    device.on_subscribe = lambda _c, _u, mid, codes, _p: ready.put(("suback", codes))
    device.on_message = on_message
    with tempfile.TemporaryDirectory() as tmp:
        Path(tmp, "c.pem").write_text(keys["certificatePem"])
        Path(tmp, "k.pem").write_text(keys["keyPair"]["PrivateKey"])
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        tls.check_hostname = False
        tls.verify_mode = ssl.CERT_NONE
        tls.load_cert_chain(str(Path(tmp, "c.pem")), str(Path(tmp, "k.pem")))
    device.tls_set_context(tls)

    # The client reconnects by itself while a fresh certificate's attachment propagates.
    _await_resolution(*ctx.endpoint_host(endpoint, 8883))
    device.connect(*ctx.endpoint_host(endpoint, 8883), keepalive=30)
    device.loop_start()
    kind, rc = _next_message(ready, "CONNACK", 60)
    assert kind == "connack" and not rc.is_failure, f"MQTT connect refused: {rc!r}"
    ctx.on_cleanup(lambda: (device.disconnect(), device.loop_stop()))

    device.subscribe([(f"{topic_root}/+/request/json", 1),
                      (f"{topic_root}/+/response/accepted/json", 1),
                      (f"{topic_root}/+/response/rejected/json", 1)])
    kind, codes = _next_message(ready, "SUBACK")
    assert kind == "suback" and not any(c.is_failure for c in codes), f"subscribe refused: {codes!r}"

    # A status filter needs a time filter; a minute-resolution bound ten minutes back from now.
    after = time.strftime("%Y-%m-%dT%H:%M", time.gmtime(time.time() - 600))
    execution_id = jobs_data.start_command_execution(
        commandArn=command_arn, targetArn=thing_arn, executionTimeoutSeconds=120,
    )["executionId"]
    assert re.fullmatch(r"[a-zA-Z0-9_-]{1,64}", execution_id), (
        f"executionId of length {len(execution_id)} is not 1-64 letters, digits, '_' or '-'")
    ctx.on_cleanup(_teardown(
        lambda: iot.delete_command_execution(executionId=execution_id, targetArn=thing_arn),
        "ResourceNotFoundException"))

    request = _next_message(requests, "command request")
    assert request.topic == f"{topic_root}/{execution_id}/request/json", (
        f"request arrived on {request.topic!r}, not the started execution's request topic")
    response_topic = f"{topic_root}/{execution_id}/response/json"
    reason = {"reasonCode": _REASON_CODE, "reasonDescription": _REASON_TEXT}

    sent = device.publish(response_topic, json.dumps({"status": "REJECTED", "statusReason": reason}),
                          qos=1)
    sent.wait_for_publish(timeout=15)
    assert sent.is_published(), "the REJECTED report was never acknowledged with a PUBACK"
    first = _next_message(verdicts, "verdict on the REJECTED report")
    assert first.topic == f"{topic_root}/{execution_id}/response/accepted/json", (
        f"the REJECTED report was answered on {first.topic!r}: {first.payload!r}")

    deadline = time.monotonic() + 60
    while True:
        got = iot.get_command_execution(executionId=execution_id, targetArn=thing_arn)
        if got["status"] in _TERMINAL or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert got["status"] == "REJECTED", f"GetCommandExecution status {got['status']!r}, expected REJECTED"
    assert got.get("statusReason") == reason, f"statusReason {got.get('statusReason')!r} is not the device's"
    before = {k: v for k, v in got.items() if k != "ResponseMetadata"}

    sent = device.publish(response_topic, json.dumps({"status": "SUCCEEDED"}), qos=1)
    sent.wait_for_publish(timeout=15)
    assert sent.is_published(), "the late SUCCEEDED report was never acknowledged with a PUBACK"
    second = _next_message(verdicts, "verdict on the late SUCCEEDED report")
    assert second.topic == f"{topic_root}/{execution_id}/response/rejected/json", (
        f"the late SUCCEEDED report was answered on {second.topic!r}: {second.payload!r}")
    refusal = json.loads(second.payload)
    got_refusal = (refusal.get("executionId"), refusal.get("error"), refusal.get("errorMessage"))
    expected = (execution_id, "TerminalStateReached",
                "Command Execution status cannot be updated to SUCCEEDED since execution has "
                "already completed with status REJECTED.")
    assert got_refusal == expected, f"refusal was {refusal!r}"

    after_refusal = iot.get_command_execution(executionId=execution_id, targetArn=thing_arn)
    after_refusal.pop("ResponseMetadata", None)
    changed = sorted(k for k in before.keys() | after_refusal.keys()
                     if before.get(k) != after_refusal.get(k))
    assert not changed, f"the refused update changed the execution's fields {changed!r}"

    deadline = time.monotonic() + 60
    while True:
        rejected = _listed(iot, thing_arn, "REJECTED", after)
        if execution_id in rejected or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert execution_id in rejected, f"status=REJECTED listing lacks the execution: {sorted(rejected)!r}"
    assert rejected[execution_id]["status"] == "REJECTED", f"listed row: {rejected[execution_id]!r}"
    for other in (st for st in _STATUSES if st != "REJECTED"):
        listed = _listed(iot, thing_arn, other, after)
        assert execution_id not in listed, f"the REJECTED execution is also listed under {other}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
