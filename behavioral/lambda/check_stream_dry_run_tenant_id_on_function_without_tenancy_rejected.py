"""stream-dry-run-tenant-id-on-function-without-tenancy-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stream-dry-run-tenant-id-on-function-without-tenancy-rejected"
GROUP = "tenancy"
SERVICES = ["lambda"]

_BASIC_POLICY = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}

# The handler logs one line per run before anything else, naming the caller's mark (or "unmarked"),
# so any request that ran the code leaves a line in the function's log group.
_SOURCE = (
    "def handler(event, context):\n"
    "    mark = event.get('mark', 'unmarked') if isinstance(event, dict) else 'unmarked'\n"
    "    print('RAN-MARK ' + str(mark))\n"
    "    return {'mark': mark, 'tenant': getattr(context, 'tenant_id', None)}\n"
)

_REFUSAL = (
    "InvalidParameterValueException",
    "The invoked function is not enabled with tenancy configuration. "
    "Remove the tenant ID from your request and try again.",
)


def _undo(fn, *gone: str):
    """A cleanup calling ``fn``; a delete answered with anything but ``gone`` raises."""

    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _drop_log_group(logs, group: str, budget_s: float = 150.0) -> None:
    """Delete ``group`` until three reads in a row find it gone; a late flush can recreate it."""
    clear = 0
    stop = time.monotonic() + budget_s
    while clear < 3:
        found = logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]
        if any(g["logGroupName"] == group for g in found):
            clear = 0
            try:
                logs.delete_log_group(logGroupName=group)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            clear += 1
        if clear < 3:
            if time.monotonic() > stop:
                raise AssertionError(f"log group {group!r} still reappearing after {budget_s}s")
            time.sleep(2)


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", _SOURCE)
    return buf.getvalue()


def _new_function(lam, name: str, role_arn: str) -> None:
    """Create the function, retrying only while the new role is not yet assumable."""
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name, Runtime="python3.13", Handler="app.handler",
                Role=role_arn, Code={"ZipFile": _package()}, Timeout=10, MemorySize=128,
                Tags={"sim2real": CHECK},
            )
            return
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidParameterValueException" or "role" not in err["Message"]:
                raise
            if attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))


def _invoke(lam, name: str, mark: str) -> dict:
    resp = lam.invoke(FunctionName=name, Payload=json.dumps({"mark": mark}).encode())
    assert resp["StatusCode"] == 200, f"invoke status {resp['StatusCode']!r}, expected 200"
    assert "FunctionError" not in resp, f"the handler failed: {resp.get('FunctionError')!r}"
    return json.loads(resp["Payload"].read())


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the error ``call`` raises; a success raises naming its result."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was expected to be refused, but it returned {result!r}")


def _marks_logged(logs, group: str) -> set[str]:
    """Every RAN-MARK value the function's log group holds so far."""
    seen: set[str] = set()
    kwargs = {"logGroupName": group, "filterPattern": '"RAN-MARK"'}
    try:
        for page in logs.get_paginator("filter_log_events").paginate(**kwargs):
            for ev in page["events"]:
                words = ev["message"].split()
                if len(words) >= 2 and words[0] == "RAN-MARK":
                    seen.add(words[1])
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    return seen


def _await_logging(ctx, lam, logs, name: str, group: str) -> set[str]:
    """Invoke until a run's line reaches the log group, so the role's log permission is in effect.

    Returns the warm-up marks sent; a run before the policy takes effect may log nothing.
    """
    sent: set[str] = set()
    for attempt in range(10):
        mark = f"warm{attempt}-" + name[-8:]
        sent.add(mark)
        _invoke(lam, name, mark)
        stop = time.monotonic() + 20.0
        while time.monotonic() < stop:
            if _marks_logged(logs, group) & sent:
                return sent
            time.sleep(2)
        if (ctx.time_left() or 900.0) < 150.0:
            break
    raise AssertionError(f"none of {len(sent)} warm-up runs reached log group {group!r}")


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data", "depends:aws-managed-policy:AWSLambdaBasicExecutionRole")
def run(ctx) -> None:
    """An InvokeWithResponseStream DryRun naming a TenantId on a function without tenancy configuration
    is refused with InvalidParameterValueException and runs nothing, while the same DryRun without
    it answers 200, runs the handler and streams back its result.
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    name = ctx.unique_name("sim2real-tsdry-")
    role_name = ctx.unique_name("sim2real-tsdry-role-")
    group = f"/aws/lambda/{name}"

    role = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=role_name, PolicyArn=_BASIC_POLICY)
    ctx.on_cleanup(_undo(
        lambda: iam.detach_role_policy(RoleName=role_name, PolicyArn=_BASIC_POLICY),
        "NoSuchEntity"))

    ctx.on_cleanup(lambda: _drop_log_group(logs, group))
    _new_function(lam, name, role["Arn"])
    ctx.on_cleanup(_undo(lambda: lam.delete_function(FunctionName=name),
                         "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    warm = _await_logging(ctx, lam, logs, name, group)

    tenancy = lam.get_function_configuration(FunctionName=name).get("TenancyConfig")
    assert tenancy is None, f"a function created without tenancy reports {tenancy!r}"

    dry = "dryplain-" + name[-8:]
    plain = lam.invoke_with_response_stream(
        FunctionName=name, InvocationType="DryRun", Payload=json.dumps({"mark": dry}).encode())
    assert plain["StatusCode"] == 200, f"stream DryRun without a TenantId answered {plain['StatusCode']!r}"
    body = b"".join(ev["PayloadChunk"]["Payload"] for ev in plain["EventStream"] if "PayloadChunk" in ev)
    streamed = json.loads(body)
    assert streamed == {"mark": dry, "tenant": None}, f"stream DryRun streamed {streamed!r}"

    got = _refusal(lambda: lam.invoke_with_response_stream(
        FunctionName=name, InvocationType="DryRun", TenantId="tenant-blue",
        Payload=json.dumps({"mark": "drytenant-" + name[-8:]}).encode()))
    assert got == _REFUSAL, f"a streamed DryRun naming a TenantId on this function gave {got!r}"

    # The accepted streamed DryRun and a buffered run afterwards are the only runs the log group holds.
    mark = "real-" + name[-8:]
    expected = {dry, mark}
    out = _invoke(lam, name, mark)
    assert out == {"mark": mark, "tenant": None}, f"the real invoke returned {out!r}"
    start = time.monotonic()
    left = ctx.time_left()
    limit = 120.0 if left is None else max(20.0, min(120.0, left - 90.0))
    seen = _marks_logged(logs, group) - warm
    while not expected <= seen:
        assert time.monotonic() - start < limit, f"marks {sorted(expected - seen)!r} never reached the log group"
        time.sleep(2)
        seen = _marks_logged(logs, group) - warm
    hold = max(10.0, 3 * (time.monotonic() - start))
    stop = time.monotonic() + hold
    while time.monotonic() < stop and seen == expected:
        time.sleep(2)
        seen |= _marks_logged(logs, group) - warm
    assert seen == expected, f"the log group holds runs {sorted(seen)!r}, expected {sorted(expected)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
