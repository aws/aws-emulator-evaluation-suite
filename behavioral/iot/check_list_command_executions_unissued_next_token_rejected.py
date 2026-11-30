"""list-command-executions-unissued-next-token-rejected."""
from __future__ import annotations

import importlib.util
import base64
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

CHECK = "list-command-executions-unissued-next-token-rejected"
GROUP = "pagination"
SERVICES = ["iot"]

_SINCE = {"after": "2024-01-01T00:00"}
_RUNS = 2
_NOT_SUCCEEDED = {"FAILED", "REJECTED", "TIMED_OUT"}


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


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises, quoting the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the listing to be refused, but it answered {answer!r}")


def _ignoring(fn, *codes: str):
    """Teardown that treats the listed not-found codes as already deleted and raises anything else."""

    def undo() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return undo


def _retrying(fn, code: str, tries: int = 8):
    """Re-call ``fn`` with backoff while it raises ``code``; the last error propagates."""
    pause = 1.0
    for n in range(tries):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code or n == tries - 1:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    raise AssertionError("retry loop fell through")


def _drop_certificate(iot, cert_id: str) -> None:
    iot.update_certificate(certificateId=cert_id, newStatus="INACTIVE")
    _retrying(lambda: iot.delete_certificate(certificateId=cert_id, forceDelete=True), "DeleteConflictException")


def _thing_policy(ctx, thing: str) -> str:
    base = f"arn:aws:iot:{ctx.region}:{ctx.account}"
    topics = f"$aws/commands/things/{thing}/executions"
    allow = [
        ("iot:Connect", f"{base}:client/{thing}"),
        ("iot:Subscribe", f"{base}:topicfilter/{topics}/+/request/json"),
        ("iot:Receive", f"{base}:topic/{topics}/*/request/json"),
        ("iot:Publish", f"{base}:topic/{topics}/*/response/json"),
    ]
    return json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": a, "Resource": r} for a, r in allow],
        }
    )


def _open_session(device, host: str, port: int, tries: int = 6) -> None:
    """Connect the device, retrying while the freshly attached policy propagates."""
    pause = 1.0
    last = None
    for _ in range(tries):
        seen = {}
        device.on_connect = lambda _c, _u, _f, reason, _p: seen.setdefault("rc", reason)
        try:
            _await_resolution(host, port)
            device.connect(host, port, keepalive=30)
            until = time.monotonic() + 10
            while "rc" not in seen and time.monotonic() < until:
                device.loop(timeout=1.0)
        except OSError as exc:
            seen["rc"] = exc
        last = seen.get("rc")
        if last is not None and not isinstance(last, OSError) and not last.is_failure:
            return
        device.disconnect()
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    raise AssertionError(f"the device connection was never accepted; last outcome {last!r}")


def _until_listed(iot, thing_arn: str, wanted: set, budget_s: float) -> None:
    """Poll the thing's one-page listing until every wanted execution shows as SUCCEEDED."""
    until = time.monotonic() + budget_s
    done: set = set()
    while time.monotonic() < until:
        page = iot.list_command_executions(targetArn=thing_arn, startedTimeFilter=_SINCE, maxResults=100)
        done = {e["executionId"] for e in page.get("commandExecutions", []) if e.get("status") == "SUCCEEDED"}
        if wanted <= done:
            return
        time.sleep(2)
    raise AssertionError(f"only {len(wanted & done)} of {len(wanted)} executions were listed SUCCEEDED in {budget_s}s")


def _until_succeeded(iot, execution_id: str, thing_arn: str, budget_s: float) -> None:
    """Poll GetCommandExecution until the device's reply is recorded as SUCCEEDED."""
    until = time.monotonic() + budget_s
    status = None
    while time.monotonic() < until:
        status = iot.get_command_execution(executionId=execution_id, targetArn=thing_arn)["status"]
        if status == "SUCCEEDED":
            return
        assert status not in _NOT_SUCCEEDED, f"the replied execution ended {status!r}"
        time.sleep(2)
    raise AssertionError(f"the execution was not SUCCEEDED within {budget_s}s; last {status!r}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control", "dp:native",
      "plane:data")
def run(ctx) -> None:
    """ListCommandExecutions for a thing with two answered executions accepts the nextToken its first
    one-entry page issued and returns the other execution, yet refuses a nextToken it never issued
    with ValidationException."""
    missing = [m for m in ("paho",) if importlib.util.find_spec(m) is None]
    if missing:
        raise RequiredToolMissing(missing, "module")
    import paho.mqtt.client as mqtt

    iot = ctx.client("iot")
    data_host = iot.describe_endpoint(endpointType="iot:Data-ATS")["endpointAddress"]
    jobs = ctx.client("iot-jobs-data", endpoint_url=ctx.endpoint_url(data_host))

    thing = ctx.unique_name("sim2real-tokdev-")
    thing_arn = iot.create_thing(thingName=thing)["thingArn"]
    ctx.on_cleanup(
        _ignoring(
            lambda: _retrying(lambda: iot.delete_thing(thingName=thing), "InvalidRequestException"),
            "ResourceNotFoundException",
        )
    )

    creds = iot.create_keys_and_certificate(setAsActive=True)
    cert_id, cert_arn = creds["certificateId"], creds["certificateArn"]
    ctx.on_cleanup(_ignoring(lambda: _drop_certificate(iot, cert_id), "ResourceNotFoundException"))

    policy = ctx.unique_name("sim2real-tokpol-")
    iot.create_policy(
        policyName=policy, policyDocument=_thing_policy(ctx, thing), tags=[{"Key": "sim2real", "Value": CHECK}]
    )
    ctx.on_cleanup(_ignoring(lambda: iot.delete_policy(policyName=policy), "ResourceNotFoundException"))
    iot.attach_policy(policyName=policy, target=cert_arn)
    ctx.on_cleanup(
        _ignoring(lambda: iot.detach_policy(policyName=policy, target=cert_arn), "ResourceNotFoundException")
    )
    iot.attach_thing_principal(thingName=thing, principal=cert_arn)
    ctx.on_cleanup(
        _ignoring(
            lambda: iot.detach_thing_principal(thingName=thing, principal=cert_arn), "ResourceNotFoundException"
        )
    )

    commands = []
    for n in range(_RUNS):
        command_id = ctx.unique_name(f"sim2real-tok{n}-")
        commands.append(
            iot.create_command(
                commandId=command_id,
                namespace="AWS-IoT",
                payload={"content": json.dumps({"probe": n}).encode(), "contentType": "application/json"},
                tags=[{"Key": "sim2real", "Value": CHECK}],
            )["commandArn"]
        )
        ctx.on_cleanup(
            _ignoring(lambda cid=command_id: iot.delete_command(commandId=cid), "ResourceNotFoundException")
        )

    inbox: queue.Queue = queue.Queue()
    executions = set()
    with tempfile.TemporaryDirectory() as scratch:
        crt, key = Path(scratch, "thing.crt"), Path(scratch, "thing.key")
        crt.write_text(creds["certificatePem"])
        key.write_text(creds["keyPair"]["PrivateKey"])
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        tls.check_hostname = False
        tls.verify_mode = ssl.CERT_NONE
        tls.load_cert_chain(certfile=str(crt), keyfile=str(key))

        device = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id=thing)
        device.tls_set_context(tls)
        device.on_message = lambda _c, _u, msg: inbox.put(msg.topic)
        acked = threading.Event()
        device.on_subscribe = lambda _c, _u, _mid, _codes, _p: acked.set()
        host, port = ctx.endpoint_host(data_host, 8883)
        _open_session(device, host, port)
        device.loop_start()
        try:
            sent = device.subscribe(f"$aws/commands/things/{thing}/executions/+/request/json", qos=1)
            assert sent[0] == mqtt.MQTT_ERR_SUCCESS, f"SUBSCRIBE was not sent: rc={sent[0]!r}"
            assert acked.wait(timeout=15), "the request-topic subscription was never acknowledged"

            for command_arn in commands:
                execution_id = _retrying(
                    lambda arn=command_arn: jobs.start_command_execution(
                        commandArn=arn, targetArn=thing_arn, executionTimeoutSeconds=120
                    ),
                    "ResourceNotFoundException",
                )["executionId"]
                ctx.on_cleanup(
                    _ignoring(
                        lambda eid=execution_id: iot.delete_command_execution(executionId=eid, targetArn=thing_arn),
                        "ResourceNotFoundException",
                    )
                )
                try:
                    topic = inbox.get(timeout=30)
                except queue.Empty:
                    raise AssertionError("no request reached the device for a started execution") from None
                assert f"/executions/{execution_id}/request/" in topic, "the request named another execution"
                ack = device.publish(
                    f"$aws/commands/things/{thing}/executions/{execution_id}/response/json",
                    json.dumps({"status": "SUCCEEDED"}),
                    qos=1,
                )
                ack.wait_for_publish(timeout=15)
                assert ack.is_published(), "the device's reply was never acknowledged"
                _until_succeeded(iot, execution_id, thing_arn, budget_s=60)
                executions.add(execution_id)
        finally:
            device.loop_stop()
            device.disconnect()

    _until_listed(iot, thing_arn, executions, budget_s=60)

    # positive control: a token the listing issued is accepted and yields the remaining execution
    first = iot.list_command_executions(targetArn=thing_arn, startedTimeFilter=_SINCE, maxResults=1)
    head = [e["executionId"] for e in first.get("commandExecutions", [])]
    assert len(head) == 1, f"a one-entry first page held {len(head)} executions"
    issued = first.get("nextToken")
    assert issued, "a first page of one of two executions carried no nextToken"
    second = iot.list_command_executions(
        targetArn=thing_arn, startedTimeFilter=_SINCE, maxResults=1, nextToken=issued
    )
    tail = [e["executionId"] for e in second.get("commandExecutions", [])]
    assert set(head + tail) == executions and len(head + tail) == _RUNS, (
        f"the issued token's page did not return the other execution: {len(tail)} entries"
    )

    forged = base64.b64encode(json.dumps({"offset": 1, "target": thing}).encode()).decode()
    assert forged != issued, "the forged token equals the issued one"
    code, message = _refusal(
        lambda: iot.list_command_executions(
            targetArn=thing_arn, startedTimeFilter=_SINCE, maxResults=1, nextToken=forged
        )
    )
    assert (code, message) == ("ValidationException", "Next token is invalid."), (
        f"an unissued nextToken was answered with {(code, message)!r}"
    )

    # the refusal changed nothing: the issued token still pages to the same execution
    again = iot.list_command_executions(
        targetArn=thing_arn, startedTimeFilter=_SINCE, maxResults=1, nextToken=issued
    )
    assert [e["executionId"] for e in again.get("commandExecutions", [])] == tail, (
        "the issued token paged to a different execution after the refusal"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
