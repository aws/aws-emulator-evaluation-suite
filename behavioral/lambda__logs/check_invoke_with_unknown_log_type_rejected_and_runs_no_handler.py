"""invoke-with-unknown-log-type-rejected-and-runs-no-handler."""
from __future__ import annotations

import base64
import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "invoke-with-unknown-log-type-rejected-and-runs-no-handler"
GROUP = "invoke-logging"
SERVICES = ["lambda", "logs"]

_BASIC_POLICY = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
_HANDLER = (
    "def handler(event, context):\n"
    "    print('ran ' + event['marker'])\n"
    "    return {'marker': event['marker']}\n"
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 5.0,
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


def _zip_source() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("main.py", _HANDLER)
    return buf.getvalue()


def _error(fn) -> tuple[str, str]:
    """(code, message) of the refusal; an unexpected success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the invoke to be refused, but it returned {result!r}")


def _group_lines(logs, group: str) -> list[str]:
    """Every message in ``group``; an empty list while the group does not exist yet."""
    lines: list[str] = []
    try:
        for page in logs.get_paginator("filter_log_events").paginate(logGroupName=group):
            lines.extend(e["message"] for e in page["events"])
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    return lines


def _ran(logs, group: str, marker: str) -> list[str]:
    return [line for line in _group_lines(logs, group) if f"ran {marker}" in line]


def _latency(observe, *, budget_s: float = 150.0, poll_s: float = 3.0):
    start = time.monotonic()
    while True:
        result = observe()
        if result:
            return time.monotonic() - start, result
        if time.monotonic() - start > budget_s:
            raise AssertionError(f"the positive control saw nothing in {budget_s}s")
        time.sleep(poll_s)


def _absent_for(observe, latency_s: float, *, floor_s: float = 10.0, poll_s: float = 3.0) -> list:
    window = max(floor_s, 3.0 * latency_s)
    deadline = time.monotonic() + window
    seen: list = []
    while True:
        seen.extend(observe())
        if time.monotonic() >= deadline:
            return seen
        time.sleep(poll_s)


def _create_function(lam, name: str, role_arn: str) -> None:
    """Create the function, retrying while the new role is not yet assumable by Lambda."""
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name, Runtime="python3.12", Role=role_arn, Handler="main.handler",
                Code={"ZipFile": _zip_source()}, Timeout=15, MemorySize=128,
                Tags={"sim2real": CHECK},
            )
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 20))  # IAM propagation of the new role exposes no condition


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane",
      "depends:aws-managed-policy:AWSLambdaBasicExecutionRole", "dp:api", "plane:data")
def run(ctx) -> None:
    """Invoke refuses a LogType outside None and Tail before the handler runs, so no handler line
    reaches the function's log group, while the same invoke with Tail runs and returns its log.
    """
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    iam = ctx.client("iam")
    fn = ctx.unique_name("sim2real-xsvc-lt-")
    group = f"/aws/lambda/{fn}"

    role = ctx.unique_name("sim2real-xsvc-lt-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=role, PolicyArn=_BASIC_POLICY)
    ctx.on_cleanup(_teardown(
        lambda: iam.detach_role_policy(RoleName=role, PolicyArn=_BASIC_POLICY), "NoSuchEntity"))

    ctx.on_cleanup(lambda: _reap_log_group(logs, group))
    _create_function(lam, fn, role_arn)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 1, "MaxAttempts": 120})

    control = ctx.unique_name("ctl-")
    resp = lam.invoke(FunctionName=fn, LogType="Tail", Payload=json.dumps({"marker": control}))
    assert resp["StatusCode"] == 200, f"control invoke answered {resp['StatusCode']!r}"
    assert "FunctionError" not in resp, f"control invoke raised: {resp.get('FunctionError')!r}"
    tail = base64.b64decode(resp["LogResult"]).decode()
    assert f"ran {control}" in tail, f"Tail log result lacks the handler line: {tail[-300:]!r}"
    latency, _ = _latency(lambda: _ran(logs, group, control))

    refused = ctx.unique_name("bad-")
    code, message = _error(
        lambda: lam.invoke(FunctionName=fn, LogType="Full", Payload=json.dumps({"marker": refused}))
    )
    expected = (
        "1 validation error detected: Value 'Full' at 'logType' failed to satisfy constraint: "
        "Member must satisfy enum value set: [Tail, None]"
    )
    assert (code, message) == ("ValidationException", expected), (
        f"LogType 'Full' was refused with {(code, message)!r}"
    )
    seen = _absent_for(lambda: _ran(logs, group, refused), latency)
    assert seen == [], f"the refused invoke still ran the handler: {seen!r}"

    resp = lam.invoke(FunctionName=fn, LogType="Tail", Payload=json.dumps({"marker": refused}))
    body = json.loads(resp["Payload"].read())
    assert body == {"marker": refused}, f"the corrected invoke returned {body!r}"
    _latency(lambda: _ran(logs, group, refused))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
