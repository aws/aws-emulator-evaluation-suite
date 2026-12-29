"""tenant-id-on-function-without-tenancy-rejected-for-sync-and-event."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tenant-id-on-function-without-tenancy-rejected-for-sync-and-event"
GROUP = "tenant-isolation"
SERVICES = ["lambda"]

_REFUSED = (
    "InvalidParameterValueException",
    "The invoked function is not enabled with tenancy configuration. Remove the tenant ID from "
    "your request and try again.",
)
_BASIC_POLICY = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
_LAMBDA_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})

_SOURCE = """\
def handler(event, context):
    print("RAN " + event["mark"])
    return {"mark": event["mark"], "tenant": getattr(context, "tenant_id", None)}
"""


def _package(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", source)
    return buf.getvalue()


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


def _refusal(fn):
    """(code, message) of the ClientError ``fn()`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the invoke carrying a tenant ID was accepted: {result!r}")


def _execution_role(ctx, iam) -> str:
    name = ctx.unique_name("sim2real-notenancy-")
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=_LAMBDA_TRUST,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=name, PolicyArn=_BASIC_POLICY)
    ctx.on_cleanup(_teardown(
        lambda n=name: iam.detach_role_policy(RoleName=n, PolicyArn=_BASIC_POLICY), "NoSuchEntity"
    ))
    return arn


def _deploy(ctx, lam, logs, role_arn: str) -> str:
    """Create a function with no tenancy configuration, retrying only on role propagation."""
    fn = ctx.unique_name("sim2real-notenancy-")
    ctx.on_cleanup(lambda f=fn: _reap_log_group(logs, f"/aws/lambda/{f}"))
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="app.handler",
                Code={"ZipFile": _package(_SOURCE)}, MemorySize=128, Timeout=15,
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda f=fn: lam.delete_function(FunctionName=f),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )
    return fn


def _ran(logs, fn: str, marks: set) -> set:
    """The marks among ``marks`` whose RAN line is in the function's log group so far."""
    group = f"/aws/lambda/{fn}"
    found: set = set()
    token = None
    while True:
        kwargs = {"logGroupName": group, "filterPattern": '"RAN "'}
        if token:
            kwargs["nextToken"] = token
        try:
            page = logs.filter_log_events(**kwargs)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return found
            raise
        for ev in page["events"]:
            for mark in marks:
                if f"RAN {mark}" in ev["message"]:
                    found.add(mark)
        token = page.get("nextToken")
        if not token:
            return found


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data", "depends:aws-managed-policy:AWSLambdaBasicExecutionRole")
def run(ctx) -> None:
    """A TenantId on a function created without tenancy configuration is refused with
    InvalidParameterValueException for RequestResponse and Event, and the handler never runs.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/tenant-isolation.html
    """
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    fn = _deploy(ctx, lam, logs, _execution_role(ctx, ctx.client("iam")))
    sync_ok, sync_bad, event_bad, event_ok = (ctx.unique_name(p) for p in ("SO", "SB", "EB", "EO"))

    control = lam.invoke(FunctionName=fn, Payload=json.dumps({"mark": sync_ok}).encode())
    body = json.loads(control["Payload"].read())
    assert control["StatusCode"] == 200 and "FunctionError" not in control, (
        f"the invoke without a tenant ID answered {control['StatusCode']!r} / "
        f"{control.get('FunctionError')!r}"
    )
    assert body == {"mark": sync_ok, "tenant": None}, f"control invoke returned {body!r}"

    got = _refusal(lambda: lam.invoke(
        FunctionName=fn, TenantId="tenant-blue", Payload=json.dumps({"mark": sync_bad}).encode()
    ))
    assert got == _REFUSED, f"a synchronous invoke with a tenant ID gave {got!r}"
    got = _refusal(lambda: lam.invoke(
        FunctionName=fn, TenantId="tenant-blue", InvocationType="Event",
        Payload=json.dumps({"mark": event_bad}).encode(),
    ))
    assert got == _REFUSED, f"an Event invoke with a tenant ID gave {got!r}"
    # A DryRun only validates the caller's permission and the parameters, and accepts the header.
    dry = lam.invoke(FunctionName=fn, TenantId="tenant-blue", InvocationType="DryRun")
    assert dry["StatusCode"] == 204, (
        f"a DryRun with a tenant ID answered {dry['StatusCode']!r}, expected 204"
    )

    sent = time.monotonic()
    queued = lam.invoke(
        FunctionName=fn, InvocationType="Event", Payload=json.dumps({"mark": event_ok}).encode()
    )
    assert queued["StatusCode"] == 202, (
        f"the Event invoke without a tenant ID answered {queued['StatusCode']!r}, expected 202"
    )
    left = ctx.time_left()
    budget = 150.0 if left is None else max(20.0, min(150.0, left - 90.0))
    seen: set = set()
    while not {sync_ok, event_ok} <= seen:
        seen = _ran(logs, fn, {sync_ok, event_ok})
        if time.monotonic() - sent > budget:
            raise AssertionError(f"the accepted invokes never logged a RAN line; saw {seen!r}")
        time.sleep(1.0)
    latency = time.monotonic() - sent

    # Hold the refused marks absent over a window sized from the accepted Event invoke's latency.
    window_end = time.monotonic() + max(10.0, 3 * latency)
    leaked: set = set()
    while True:
        leaked |= _ran(logs, fn, {sync_bad, event_bad})
        if time.monotonic() >= window_end:
            break
        time.sleep(2.0)
    assert leaked == set(), f"the handler ran for refused invokes: {sorted(leaked)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
