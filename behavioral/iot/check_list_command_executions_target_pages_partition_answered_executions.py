"""list-command-executions-target-pages-partition-answered-executions."""
from __future__ import annotations

import importlib.util
import json
import queue
import ssl
import tempfile
import threading
import socket
import time
from pathlib import Path

from botocore.exceptions import ClientError

from fidelity_tests_runner import RequiredToolMissing

from behavioral_harness import tags

CHECK = "list-command-executions-target-pages-partition-answered-executions"
GROUP = "pagination"
SERVICES = ["iot"]

_SINCE = {"after": "2024-01-01T00:00"}
_COMMANDS = 3
_UNSUCCESSFUL = {"FAILED", "REJECTED", "TIMED_OUT"}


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


def _gone(fn, *codes: str):
    def undo() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return undo


def _with_backoff(fn, retry_code: str, attempts: int = 8):
    """Call ``fn`` until it stops raising ``retry_code``; raise the last error after ``attempts``."""
    delay = 1.0
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != retry_code or attempt == attempts - 1:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    raise AssertionError("unreachable")


def _retire_certificate(iot, cert_id: str) -> None:
    iot.update_certificate(certificateId=cert_id, newStatus="INACTIVE")
    _with_backoff(
        lambda: iot.delete_certificate(certificateId=cert_id, forceDelete=True),
        "DeleteConflictException",
    )


def _device_policy(ctx, thing_name: str) -> str:
    prefix = f"arn:aws:iot:{ctx.region}:{ctx.account}"
    commands = f"$aws/commands/things/{thing_name}/executions"
    return json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Action": "iot:Connect", "Resource": f"{prefix}:client/{thing_name}"},
                {
                    "Effect": "Allow",
                    "Action": "iot:Subscribe",
                    "Resource": f"{prefix}:topicfilter/{commands}/+/request/json",
                },
                {"Effect": "Allow", "Action": "iot:Receive", "Resource": f"{prefix}:topic/{commands}/*/request/json"},
                {"Effect": "Allow", "Action": "iot:Publish", "Resource": f"{prefix}:topic/{commands}/*/response/json"},
            ],
        }
    )


def _await_succeeded(iot, execution_id: str, thing_arn: str, budget_s: float) -> None:
    """Poll GetCommandExecution until the device's SUCCEEDED reply is recorded; any other end state fails."""
    deadline = time.monotonic() + budget_s
    status = None
    while time.monotonic() < deadline:
        status = iot.get_command_execution(executionId=execution_id, targetArn=thing_arn)["status"]
        if status == "SUCCEEDED":
            return
        assert status not in _UNSUCCESSFUL, f"the answered execution ended {status!r}, not SUCCEEDED"
        time.sleep(2)
    raise AssertionError(f"execution never reached SUCCEEDED in {budget_s}s; last {status!r}")


def _await_listed(iot, thing_arn: str, expected: list[str], budget_s: float) -> dict:
    """Poll the one-page listing for the thing until it holds every expected execution as SUCCEEDED."""
    deadline = time.monotonic() + budget_s
    listed: set = set()
    while time.monotonic() < deadline:
        whole = iot.list_command_executions(targetArn=thing_arn, startedTimeFilter=_SINCE, maxResults=100)
        listed = {e["executionId"] for e in whole.get("commandExecutions", []) if e.get("status") == "SUCCEEDED"}
        if set(expected) <= listed:
            return whole
        time.sleep(2)
    raise AssertionError(
        f"the listing never held every answered execution as SUCCEEDED in {budget_s}s: "
        f"{len(set(expected) & listed)} of {len(expected)}"
    )


@tags("axis:happy-path", "cap:c2", "cap:c6", "concern:data-plane", "dp:native", "plane:data")
def run(ctx) -> None:
    """ListCommandExecutions for a thing, one result per page, returns each execution its device
    answered exactly once across the pages, and its last page carries no nextToken."""
    missing = [m for m in ("paho",) if importlib.util.find_spec(m) is None]
    if missing:
        raise RequiredToolMissing(missing, "module")
    import paho.mqtt.client as mqtt

    iot = ctx.client("iot")
    endpoint = iot.describe_endpoint(endpointType="iot:Data-ATS")["endpointAddress"]
    jobs = ctx.client("iot-jobs-data", endpoint_url=ctx.endpoint_url(endpoint))

    thing_name = ctx.unique_name("sim2real-pgdev-")
    thing_arn = iot.create_thing(thingName=thing_name)["thingArn"]
    ctx.on_cleanup(
        _gone(
            lambda: _with_backoff(lambda: iot.delete_thing(thingName=thing_name), "InvalidRequestException"),
            "ResourceNotFoundException",
        )
    )

    keys = iot.create_keys_and_certificate(setAsActive=True)
    cert_id, cert_arn = keys["certificateId"], keys["certificateArn"]
    ctx.on_cleanup(_gone(lambda: _retire_certificate(iot, cert_id), "ResourceNotFoundException"))

    policy_name = ctx.unique_name("sim2real-pgpol-")
    iot.create_policy(
        policyName=policy_name,
        policyDocument=_device_policy(ctx, thing_name),
        tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_gone(lambda: iot.delete_policy(policyName=policy_name), "ResourceNotFoundException"))
    iot.attach_policy(policyName=policy_name, target=cert_arn)
    ctx.on_cleanup(
        _gone(lambda: iot.detach_policy(policyName=policy_name, target=cert_arn), "ResourceNotFoundException")
    )
    iot.attach_thing_principal(thingName=thing_name, principal=cert_arn)
    ctx.on_cleanup(
        _gone(
            lambda: iot.detach_thing_principal(thingName=thing_name, principal=cert_arn),
            "ResourceNotFoundException",
        )
    )

    command_arns = []
    for i in range(_COMMANDS):
        command_id = ctx.unique_name(f"sim2real-pg{i}-")
        command_arns.append(
            iot.create_command(
                commandId=command_id,
                namespace="AWS-IoT",
                payload={"content": json.dumps({"step": i}).encode(), "contentType": "application/json"},
                tags=[{"Key": "sim2real", "Value": CHECK}],
            )["commandArn"]
        )
        ctx.on_cleanup(
            _gone(lambda cid=command_id: iot.delete_command(commandId=cid), "ResourceNotFoundException")
        )

    requests: queue.Queue = queue.Queue()
    with tempfile.TemporaryDirectory() as tmp:
        cert_file, key_file = Path(tmp, "device.crt"), Path(tmp, "device.key")
        cert_file.write_text(keys["certificatePem"])
        key_file.write_text(keys["keyPair"]["PrivateKey"])
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        tls.check_hostname = False
        tls.verify_mode = ssl.CERT_NONE
        tls.load_cert_chain(certfile=str(cert_file), keyfile=str(key_file))

        device = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id=thing_name)
        device.tls_set_context(tls)
        device.on_message = lambda _c, _u, msg: requests.put(msg.topic)
        subscribed = threading.Event()
        device.on_subscribe = lambda _c, _u, _mid, _codes, _p: subscribed.set()
        host, port = ctx.endpoint_host(endpoint, 8883)
        _connect(device, host, port)
        device.loop_start()
        try:
            sub = device.subscribe(f"$aws/commands/things/{thing_name}/executions/+/request/json", qos=1)
            assert sub[0] == mqtt.MQTT_ERR_SUCCESS, f"SUBSCRIBE was not sent: rc={sub[0]!r}"
            assert subscribed.wait(timeout=15), "IoT Core never acknowledged the request-topic subscription"

            answered = []
            for command_arn in command_arns:
                started = _with_backoff(
                    lambda arn=command_arn: jobs.start_command_execution(
                        commandArn=arn, targetArn=thing_arn, executionTimeoutSeconds=120
                    ),
                    "ResourceNotFoundException",
                )
                execution_id = started["executionId"]
                ctx.on_cleanup(
                    _gone(
                        lambda eid=execution_id: iot.delete_command_execution(executionId=eid, targetArn=thing_arn),
                        "ResourceNotFoundException",
                    )
                )
                try:
                    topic = requests.get(timeout=30)
                except queue.Empty:
                    raise AssertionError("the device received no request for a started execution") from None
                topic_id = topic.split("/executions/")[1].split("/")[0]
                assert topic_id == execution_id, "the request topic named a different execution than was started"
                reply = device.publish(
                    f"$aws/commands/things/{thing_name}/executions/{execution_id}/response/json",
                    json.dumps({"status": "SUCCEEDED"}),
                    qos=1,
                )
                reply.wait_for_publish(timeout=15)
                assert reply.is_published(), "the device's SUCCEEDED reply was never acknowledged"
                _await_succeeded(iot, execution_id, thing_arn, budget_s=60)
                answered.append(execution_id)
        finally:
            device.loop_stop()
            device.disconnect()

    whole = _await_listed(iot, thing_arn, answered, budget_s=60)

    pages = []
    token = None
    while True:
        kwargs = {"targetArn": thing_arn, "startedTimeFilter": _SINCE, "maxResults": 1}
        if token:
            kwargs["nextToken"] = token
        page = iot.list_command_executions(**kwargs)
        pages.append(page)
        token = page.get("nextToken")
        if not token:
            break
        assert len(pages) <= _COMMANDS + 1, f"paging did not end after {len(pages)} pages"

    sizes = [len(p.get("commandExecutions", [])) for p in pages]
    assert all(size <= 1 for size in sizes), f"a page held more than maxResults=1 entries: {sizes!r}"
    paged = [e["executionId"] for p in pages for e in p.get("commandExecutions", [])]
    assert len(paged) == len(set(paged)), f"an execution repeated across pages: {len(paged)} ids, {len(set(paged))} distinct"
    assert sorted(paged) == sorted(answered), (
        f"the pages held {len(paged)} executions, {len(set(paged) & set(answered))} of the {len(answered)} answered"
    )
    assert "nextToken" not in pages[-1], "the last page still carried a nextToken"

    unpaged = {e["executionId"]: e for e in whole.get("commandExecutions", [])}
    assert sorted(unpaged) == sorted(answered), (
        f"one full page listed {len(unpaged)} executions; {len(answered)} were answered"
    )
    assert "nextToken" not in whole, "a page holding every execution still carried a nextToken"
    statuses = sorted({e["status"] for e in unpaged.values()})
    assert statuses == ["SUCCEEDED"], f"listed statuses were {statuses!r}"
    listed_commands = sorted(e["commandArn"] for e in unpaged.values())
    assert listed_commands == sorted(command_arns), "the listed executions name other commands than were run"


def _connect(device, host: str, port: int, attempts: int = 6) -> None:
    """Connect, retrying a refused or dropped connection while the new policy takes effect."""
    delay = 1.0
    outcome = None
    for _ in range(attempts):
        result = {}
        device.on_connect = lambda _c, _u, _f, reason, _p: result.setdefault("rc", reason)
        try:
            _await_resolution(host, port)
            device.connect(host, port, keepalive=30)
            deadline = time.monotonic() + 10
            while "rc" not in result and time.monotonic() < deadline:
                device.loop(timeout=1.0)
        except OSError as exc:
            result["rc"] = exc
        outcome = result.get("rc")
        if outcome is not None and not isinstance(outcome, OSError) and not outcome.is_failure:
            return
        device.disconnect()
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    raise AssertionError(f"IoT Core never accepted the device connection; last outcome {outcome!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
