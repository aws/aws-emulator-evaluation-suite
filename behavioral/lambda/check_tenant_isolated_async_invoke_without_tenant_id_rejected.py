"""tenant-isolated-async-invoke-without-tenant-id-rejected."""
from __future__ import annotations

import io
import json
import time
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "tenant-isolated-async-invoke-without-tenant-id-rejected"
GROUP = "tenant-isolation"
SERVICES = ["lambda"]

_SOURCE = """\
import json


def handler(event, context):
    print(json.dumps({"nonce": event["nonce"], "tenant": context.tenant_id}))
    return {"done": True}
"""

_ASSUME = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}

_LOGGING_POLICY = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"


def _code_zip() -> bytes:
    raw = io.BytesIO()
    with zipfile.ZipFile(raw, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("app.py", _SOURCE)
    return raw.getvalue()


def _teardown(undo, *not_found: str):
    """Run ``undo()``; only the named not-found codes count as already gone, anything else raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 2.0,
                    budget_s: float = 120.0) -> None:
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


def _budget_s(ctx, cap_s: float) -> float:
    """``cap_s``, shortened so a wait ends with its own message before the runner's deadline."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 10.0))


def _logging_role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-tiasync-")
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(_ASSUME),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.attach_role_policy(RoleName=name, PolicyArn=_LOGGING_POLICY)
    ctx.on_cleanup(_teardown(
        lambda: iam.detach_role_policy(RoleName=name, PolicyArn=_LOGGING_POLICY), "NoSuchEntity"
    ))
    return arn


def _isolated_function(ctx, lam, role_arn: str) -> str:
    name = ctx.unique_name("sim2real-tiasync-")
    logs = ctx.client("logs")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name, Role=role_arn, Runtime="python3.13", Handler="app.handler",
                Code={"ZipFile": _code_zip()}, Timeout=5, MemorySize=128,
                TenancyConfig={"TenantIsolationMode": "PER_TENANT"},
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            # A new execution role is not assumable by Lambda until IAM propagates it.
            if "cannot be assumed" not in exc.response["Error"].get("Message", "") or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    return name


def _logged(logs, group: str, nonce: str) -> list:
    """The handler's log records carrying ``nonce``; none while the group does not exist yet."""
    found = []
    kwargs = {"logGroupName": group, "filterPattern": f'"{nonce}"'}
    while True:
        try:
            page = logs.filter_log_events(**kwargs)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return []
            raise
        for event in page["events"]:
            try:
                record = json.loads(event["message"])
            except ValueError:
                continue
            if record.get("nonce") == nonce:
                found.append(record)
        if not page.get("nextToken"):
            return found
        kwargs["nextToken"] = page["nextToken"]


def _queue(lam, fn: str, nonce: str, **extra) -> int:
    return lam.invoke(
        FunctionName=fn, InvocationType="Event", Payload=json.dumps({"nonce": nonce}), **extra
    )["StatusCode"]


def _await_delivery(ctx, logs, group: str, nonce: str, cap_s: float) -> tuple:
    """``(seconds, records)`` once the handler has logged ``nonce``; empty records on timeout."""
    start = time.monotonic()
    deadline = start + _budget_s(ctx, cap_s)
    while True:
        records = _logged(logs, group, nonce)
        if records or time.monotonic() >= deadline:
            return time.monotonic() - start, records
        time.sleep(2.0)


def _refusal(fn) -> tuple:
    """``(code, message)`` the call is refused with; a call that succeeds fails the check."""
    try:
        outcome = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {outcome!r}")


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data",
      "depends:aws-managed-policy:AWSLambdaBasicExecutionRole")
def run(ctx) -> None:
    """An asynchronous invoke of a per-tenant isolated function without a TenantId is refused at
    once and its event never runs, while the same event queued with a TenantId runs as that tenant.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/tenant-isolation-invoke.html
    """
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    fn = _isolated_function(ctx, lam, _logging_role(ctx))
    group = f"/aws/lambda/{fn}"

    # Positive control. The first events can run before the role's logging grant has propagated
    # and leave no record, so a bounded number of fresh events is sent until one is seen.
    latency, seen = 0.0, []
    for _ in range(4):
        control = f"control-{uuid.uuid4().hex}"
        status = _queue(lam, fn, control, TenantId="tenant-amber")
        assert status == 202, f"a queued invoke with a TenantId returned status {status!r}"
        latency, seen = _await_delivery(ctx, logs, group, control, 60.0)
        if seen:
            break
    assert seen, "no queued event with a TenantId was ever logged by the handler"
    assert {r["tenant"] for r in seen} == {"tenant-amber"}, (
        f"the queued event ran as tenant(s) {sorted({r['tenant'] for r in seen})!r}"
    )

    probe = f"probe-{uuid.uuid4().hex}"
    code, message = _refusal(lambda: _queue(lam, fn, probe))
    assert code == "InvalidParameterValueException", (
        f"a queued invoke without a TenantId was refused with {code!r}: {message!r}"
    )
    assert message == (
        "The invoked function is enabled with tenancy configuration. "
        "Add a valid tenant ID in your request and try again."
    ), f"unexpected refusal message: {message!r}"

    window = max(10.0, 3 * latency)
    leaked: list = []
    window_end = time.monotonic() + window
    while True:
        leaked.extend(_logged(logs, group, probe))
        if time.monotonic() >= window_end:
            break
        time.sleep(2.0)
    assert leaked == [], f"the refused event ran anyway within {window:.0f}s: {leaked!r}"

    status = _queue(lam, fn, probe, TenantId="tenant-cobalt")
    assert status == 202, f"re-queueing the event with a TenantId returned status {status!r}"
    _, restored = _await_delivery(ctx, logs, group, probe, 120.0)
    assert restored, "the re-queued event with a TenantId was never logged by the handler"
    assert {r["tenant"] for r in restored} == {"tenant-cobalt"}, (
        f"the re-queued event was logged as {restored!r}, not as tenant-cobalt"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
