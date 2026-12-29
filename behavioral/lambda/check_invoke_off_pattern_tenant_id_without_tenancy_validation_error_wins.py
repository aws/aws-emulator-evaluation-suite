"""invoke-off-pattern-tenant-id-without-tenancy-validation-error-wins."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "invoke-off-pattern-tenant-id-without-tenancy-validation-error-wins"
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

# The handler logs one line per run naming the caller's mark, so a refused request that still ran
# would leave its mark in the function's log group.
_SOURCE = (
    "def handler(event, context):\n"
    "    tenant = getattr(context, 'tenant_id', None)\n"
    "    print('RAN-MARK ' + event['mark'])\n"
    "    return {'mark': event['mark'], 'tenant': tenant}\n"
)

_NOT_ENABLED = (
    "InvalidParameterValueException",
    "The invoked function is not enabled with tenancy configuration. "
    "Remove the tenant ID from your request and try again.",
)

# "%" is outside the characters the TenantId pattern admits.
_OFF_PATTERN = "acct%3"


def _pattern_refusal(value: str) -> tuple[str, str]:
    return (
        "ValidationException",
        f"1 validation error detected: Value '{value}' at 'tenantId' failed to satisfy "
        "constraint: Member must satisfy regular expression pattern: [a-zA-Z0-9\\._:\\/=+\\-@ ]+",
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


@tags("axis:precedence", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data", "depends:aws-managed-policy:AWSLambdaBasicExecutionRole")
def run(ctx) -> None:
    """An Invoke on a function without tenancy configuration whose TenantId is also off its pattern is
    refused with the TenantId ValidationException, not the InvalidParameterValueException a valid
    TenantId gets there; neither request runs the handler, and dropping the TenantId invokes.
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    name = ctx.unique_name("sim2real-tprec-")
    role_name = ctx.unique_name("sim2real-tprec-role-")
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

    sfx = name[-8:]
    before, both, single, after = "before-" + sfx, "both-" + sfx, "single-" + sfx, "after-" + sfx
    first = _invoke(lam, name, before)
    assert first == {"mark": before, "tenant": None}, f"control invoke returned {first!r}"

    # Two breaks at once: the function has no tenancy and the TenantId is off its pattern.
    got = _refusal(lambda: lam.invoke(
        FunctionName=name, TenantId=_OFF_PATTERN, Payload=json.dumps({"mark": both}).encode()))
    assert got == _pattern_refusal(_OFF_PATTERN), (
        f"an off-pattern TenantId on a function without tenancy gave {got!r}")

    # The tenancy break alone, with a TenantId inside the pattern.
    alone = _refusal(lambda: lam.invoke(
        FunctionName=name, TenantId="acct-3", Payload=json.dumps({"mark": single}).encode()))
    assert alone == _NOT_ENABLED, f"a valid TenantId on a function without tenancy gave {alone!r}"

    last = _invoke(lam, name, after)
    assert last == {"mark": after, "tenant": None}, f"invoke after the refusals returned {last!r}"

    # Both control runs reach the log group; the refused request must never appear beside them.
    start = time.monotonic()
    left = ctx.time_left()
    limit = 120.0 if left is None else max(20.0, min(120.0, left - 90.0))
    seen = _marks_logged(logs, group) - warm
    while not {before, after} <= seen:
        assert time.monotonic() - start < limit, (
            f"control marks {sorted({before, after} - seen)!r} never reached the log group")
        time.sleep(2)
        seen = _marks_logged(logs, group) - warm
    hold = max(10.0, 3 * (time.monotonic() - start))
    stop = time.monotonic() + hold
    while time.monotonic() < stop and not {both, single} & seen:
        time.sleep(2)
        seen |= _marks_logged(logs, group) - warm
    assert not {both, single} & seen, (
        f"a refused invoke ran the handler; logged marks {sorted(seen)!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
