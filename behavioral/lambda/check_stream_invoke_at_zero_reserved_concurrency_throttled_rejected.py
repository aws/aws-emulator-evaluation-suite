"""stream-invoke-at-zero-reserved-concurrency-throttled-rejected."""
from __future__ import annotations

import io
import json
import time
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'stream-invoke-at-zero-reserved-concurrency-throttled-rejected'
GROUP = 'concurrency'
SERVICES = ['lambda']

_SOURCE = (
    "import json\n"
    "def handler(event, context):\n"
    "    print('ran-marker=' + event['marker'])\n"
    "    return {'marker': event['marker'], 'ok': True}\n"
)
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}
_BASIC = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 180.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent; raise if not."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} kept coming back for {budget_s}s")
            time.sleep(interval_s)


def _latency(observe, *, budget_s: float = 120.0, poll_s: float = 1.0):
    """``(seconds, result)`` until ``observe()`` first returns something truthy."""
    start = time.monotonic()
    while True:
        result = observe()
        if result:
            return time.monotonic() - start, result
        if time.monotonic() - start > budget_s:
            raise AssertionError(f"the control invocation logged nothing in {budget_s}s")
        time.sleep(poll_s)


def _absent_for(observe, latency_s: float, *, factor: float = 3.0, floor_s: float = 10.0,
                poll_s: float = 1.0) -> list:
    """Everything ``observe()`` returned over ``max(floor_s, factor * latency_s)`` seconds."""
    deadline = time.monotonic() + max(floor_s, factor * latency_s)
    seen: list = []
    while True:
        seen.extend(observe())
        if time.monotonic() >= deadline:
            return seen
        time.sleep(poll_s)


def _zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", _SOURCE)
    return buf.getvalue()


def _role(ctx, iam) -> str:
    """An execution role of this check's own, with basic logging only."""
    name = ctx.unique_name("sim2real-behav-rcz-")
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(_TRUST),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=name, PolicyArn=_BASIC)
    ctx.on_cleanup(_teardown(
        lambda n=name: iam.detach_role_policy(RoleName=n, PolicyArn=_BASIC), "NoSuchEntity"))
    return arn


def _create_function(lam, name: str, role_arn: str) -> None:
    """CreateFunction, retried only while the new role is not yet assumable."""
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="index.handler",
                Code={"ZipFile": _zip()}, Timeout=10, MemorySize=128, Tags={"sim2real": CHECK})
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))


def _active(ctx, lam, name: str) -> None:
    """Poll until the function leaves Pending for Active."""
    left = ctx.time_left()
    deadline = time.monotonic() + (120.0 if left is None else max(5.0, min(120.0, left - 60)))
    while True:
        conf = lam.get_function_configuration(FunctionName=name)
        if conf["State"] == "Active":
            return
        assert conf["State"] == "Pending", f"function became {conf['State']!r}: {conf.get('StateReason')!r}"
        assert time.monotonic() < deadline, "function still Pending at the deadline"
        time.sleep(2)


def _stream(lam, name: str, marker: str) -> tuple[bytes, list]:
    """One streaming invoke: the concatenated chunk bytes and the InvokeComplete events."""
    resp = lam.invoke_with_response_stream(
        FunctionName=name, Payload=json.dumps({"marker": marker}).encode())
    assert resp["StatusCode"] == 200, f"stream invoke answered {resp['StatusCode']!r}"
    data, complete = b"", []
    for event in resp["EventStream"]:
        if "PayloadChunk" in event:
            data += event["PayloadChunk"]["Payload"]
        elif "InvokeComplete" in event:
            complete.append(event["InvokeComplete"])
    return data, complete


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "depends:aws-managed-policy:AWSLambdaBasicExecutionRole", "dp:api", "plane:data")
def run(ctx) -> None:
    """Once a reserved concurrency of zero applies, InvokeWithResponseStream is refused with
    TooManyRequestsException and the handler never runs; lifting the limit lets the call stream.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/configuration-concurrency.html
    """
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    name = ctx.unique_name("sim2real-behav-rcz-")
    group = f"/aws/lambda/{name}"
    role_arn = _role(ctx, ctx.client("iam"))
    ctx.on_cleanup(lambda: _reap_log_group(logs, group))
    _create_function(lam, name, role_arn)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    _active(ctx, lam, name)

    def ran(marker: str) -> list:
        try:
            events = logs.filter_log_events(
                logGroupName=group, filterPattern=f'"ran-marker={marker}"')["events"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return []
            raise
        return [e["message"] for e in events if f"ran-marker={marker}" in e["message"]]

    control = uuid.uuid4().hex
    data, complete = _stream(lam, name, control)
    assert json.loads(data) == {"marker": control, "ok": True}, f"control streamed {data!r}"
    assert len(complete) == 1 and "ErrorCode" not in complete[0], f"control completion {complete!r}"
    latency, _ = _latency(lambda: ran(control))

    lam.put_function_concurrency(FunctionName=name, ReservedConcurrentExecutions=0)
    held = lam.get_function_concurrency(FunctionName=name)
    assert held.get("ReservedConcurrentExecutions") == 0, f"reserved concurrency read back {held!r}"

    # The new limit may take a moment to apply: a call before it does streams its own result
    # whole; the first refused call ends the loop, and no refused call's marker may ever log.
    err, throttled = None, []
    for attempt in range(6):
        marker = uuid.uuid4().hex
        try:
            data, complete = _stream(lam, name, marker)
        except ClientError as exc:
            err = exc.response
            throttled.append(marker)
            break
        assert json.loads(data) == {"marker": marker, "ok": True}, (
            f"an unthrottled attempt streamed {data!r}")
        assert len(complete) == 1 and "ErrorCode" not in complete[0], (
            f"an unthrottled attempt completed with {complete!r}")
        time.sleep(min(2 ** attempt, 8))
    assert err is not None, "six stream invokes at zero reserved concurrency all ran"
    got = (err["Error"]["Code"], err["Error"]["Message"], err.get("Reason"))
    assert got == ("TooManyRequestsException", "Rate Exceeded.",
                   "ReservedFunctionConcurrentInvocationLimitExceeded"), (
        f"a zero-concurrency stream invoke was refused with {got!r}")
    assert err["ResponseMetadata"]["HTTPStatusCode"] == 429, (
        f"throttle status {err['ResponseMetadata']['HTTPStatusCode']!r}")
    seen = _absent_for(lambda: [m for t in throttled for m in ran(t)], latency)
    assert seen == [], f"a throttled invoke still ran the handler: {seen!r}"

    lam.delete_function_concurrency(FunctionName=name)
    again = uuid.uuid4().hex
    # Lifting the limit may also take a moment; only its throttle is waited through.
    for attempt in range(6):
        try:
            data, complete = _stream(lam, name, again)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "TooManyRequestsException" or attempt == 5:
                raise
            time.sleep(min(2 ** attempt, 8))
    assert json.loads(data) == {"marker": again, "ok": True}, f"after lifting the limit: {data!r}"
    assert len(complete) == 1 and "ErrorCode" not in complete[0], f"restored completion {complete!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
