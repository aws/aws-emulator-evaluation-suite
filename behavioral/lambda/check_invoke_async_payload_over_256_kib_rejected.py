"""invoke-async-payload-over-256-kib-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "invoke-async-payload-over-256-kib-rejected"
GROUP = "payload-limits"
SERVICES = ["lambda"]

_LIMIT = 262144

_RECEIVER = '''
import json


def handler(event, context):
    print(json.dumps({"arrived": event["via"], "pad": len(event["pad"])}))
    return {"ok": True}
'''

_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})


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


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 180.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent."""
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
                raise AssertionError(
                    f"log group still present after {budget_s}s of deletes; {absent} clean reads"
                )
            time.sleep(interval_s)


def _latency(observe, *, budget_s: float = 120.0, poll_s: float = 1.0):
    """``(seconds, result)`` until ``observe()`` first returns something truthy: the positive's L."""
    start = time.monotonic()
    while True:
        result = observe()
        if result:
            return time.monotonic() - start, result
        if time.monotonic() - start > budget_s:
            raise AssertionError(f"the positive control saw nothing in {budget_s}s")
        time.sleep(poll_s)


def _absent_for(observe, latency_s: float, *, factor: float = 3.0, floor_s: float = 10.0,
                poll_s: float = 1.0) -> list:
    """Everything ``observe()`` returned over ``max(floor_s, factor * latency_s)`` seconds."""
    window = max(floor_s, factor * latency_s)
    deadline = time.monotonic() + window
    seen: list = []
    while True:
        seen.extend(observe())
        if time.monotonic() >= deadline:
            return seen
        time.sleep(poll_s)


def _refusal(call) -> tuple:
    """The (code, message) ``call`` is refused with; an unexpected success raises."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call answered {result!r}")


def _pad_for(via: str, size: int) -> int:
    """The pad length that makes the compact event for ``via`` exactly ``size`` bytes."""
    return size - len(json.dumps({"via": via, "pad": ""}, separators=(",", ":")))


def _sized(via: str, size: int) -> bytes:
    """A JSON event of exactly ``size`` bytes naming the path it is sent through."""
    body = json.dumps({"via": via, "pad": "q" * _pad_for(via, size)},
                      separators=(",", ":")).encode()
    assert len(body) == size, f"built a {len(body)}-byte event, wanted {size}"
    return body


def _arrivals(logs, group: str) -> list:
    """The ``arrived`` markers the receiver has logged so far."""
    found = []
    try:
        pages = logs.get_paginator("filter_log_events").paginate(
            logGroupName=group, filterPattern='"arrived"')
        for page in pages:
            for event in page["events"]:
                line = event["message"].strip()
                if line.startswith("{"):
                    found.append(json.loads(line))
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    return found


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """InvokeAsync queues an event of exactly 262144 bytes and refuses one byte more, which never
    runs, while Invoke with InvocationType Event still delivers that larger event.

    Reference: https://docs.aws.amazon.com/lambda/latest/api/API_InvokeAsync.html
    Reference: https://docs.aws.amazon.com/lambda/latest/dg/gettingstarted-limits.html
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    role = ctx.unique_name("sim2real-iasize-role-")
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=_TRUST,
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="receiver-logs", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Resource": "*", "Action": [
            "logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"]}],
    }))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="receiver-logs"), "NoSuchEntity"))

    fn = ctx.unique_name("sim2real-iasize-fn-")
    group = f"/aws/lambda/{fn}"
    ctx.on_cleanup(lambda: _reap_log_group(logs, group))
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("receiver.py", _RECEIVER)
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="receiver.handler",
                Code={"ZipFile": buf.getvalue()}, Timeout=30, MemorySize=256,
                Tags={"sim2real": CHECK})
            break
        except ClientError as exc:
            # A new role is assumable by Lambda only after IAM propagates it; no read reports that.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=fn,
                                              WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    at_limit = lam.invoke_async(FunctionName=fn, InvokeArgs=_sized("async-at-limit", _LIMIT))
    assert at_limit["Status"] == 202, f"InvokeAsync of {_LIMIT} bytes answered {at_limit['Status']!r}"

    over = _LIMIT + 1
    got = _refusal(lambda: lam.invoke_async(FunctionName=fn,
                                            InvokeArgs=_sized("async-over-limit", over)))
    assert got == ("RequestEntityTooLargeException",
                   f"{over} byte payload is too large for the Event invocation type "
                   f"(limit {_LIMIT} bytes)"), f"InvokeAsync of {over} bytes answered {got!r}"

    queued = lam.invoke(FunctionName=fn, InvocationType="Event",
                        Payload=_sized("event-over-limit", over))
    assert queued["StatusCode"] == 202, f"Invoke Event of {over} bytes answered {queued['StatusCode']!r}"

    pads = {"async-at-limit": _pad_for("async-at-limit", _LIMIT),
            "event-over-limit": _pad_for("event-over-limit", over)}

    def delivered():
        seen = {a["arrived"]: a["pad"] for a in _arrivals(logs, group)}
        return seen if all(v in seen for v in pads) else None

    latency, seen = _latency(delivered, budget_s=180.0, poll_s=2.0)
    assert {v: seen[v] for v in pads} == pads, (
        f"the accepted events arrived with pad lengths {seen!r}, expected {pads!r}"
    )
    late = _absent_for(lambda: [a for a in _arrivals(logs, group)
                                if a["arrived"] == "async-over-limit"], latency, poll_s=3.0)
    assert late == [], f"the refused {over}-byte event ran anyway: {late!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
