"""stream-invoke-of-pending-snapstart-version-rejected-until-active."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stream-invoke-of-pending-snapstart-version-rejected-until-active"
GROUP = "function-states"
SERVICES = ["lambda"]

_SOURCE = (
    "import json\n"
    "def handler(event, context):\n"
    "    return {'served_by': context.function_version, 'echo': event.get('marker')}\n"
)


def _budget_s(ctx, cap: float) -> float:
    """A wait bound that fits inside what is left of the check's own budget."""
    left = ctx.time_left()
    if left is None:
        left = cap + 60.0
    return max(15.0, min(cap, left - 60.0))


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("snap_app.py", _SOURCE)
    return buf.getvalue()


def _teardown(undo, *not_found: str):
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
    """Delete ``name`` until several consecutive reads find it gone; late log flushes recreate it."""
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
                raise AssertionError(f"log group still present after {budget_s}s; {absent} clean reads")
            time.sleep(interval_s)


def _role(ctx, fn_name: str) -> str:
    """An execution role whose inline policy lets the function write only its own logs."""
    iam = ctx.client("iam")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    name = ctx.unique_name("sim2real-snaprole-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    group = f"arn:{partition}:logs:{ctx.region}:{ctx.account}:log-group:/aws/lambda/{fn_name}"
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": ["logs:CreateLogGroup"], "Resource": group},
            {"Effect": "Allow", "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
             "Resource": f"{group}:*"},
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="own-logs", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="own-logs"),
                             "NoSuchEntity"))
    return arn


def _state(lam, fn_name: str, qualifier: str) -> str:
    return lam.get_function_configuration(FunctionName=fn_name, Qualifier=qualifier)["State"]


def _wait_left_pending(ctx, lam, fn_name: str, qualifier: str) -> str:
    deadline = time.monotonic() + _budget_s(ctx, 300.0)
    while True:
        state = _state(lam, fn_name, qualifier)
        if state != "Pending":
            return state
        if time.monotonic() > deadline:
            raise AssertionError(f"version {qualifier} still Pending when the wait ran out")
        time.sleep(2)


def _stream(lam, fn_name: str, qualifier: str, marker: str):
    """Invoke through the response stream; return (executed version, parsed payload, completion)."""
    resp = lam.invoke_with_response_stream(
        FunctionName=fn_name, Qualifier=qualifier, Payload=json.dumps({"marker": marker}).encode())
    body = b""
    complete = None
    for event in resp["EventStream"]:
        if "PayloadChunk" in event:
            body += event["PayloadChunk"]["Payload"]
        if "InvokeComplete" in event:
            complete = event["InvokeComplete"]
    return resp.get("ExecutedVersion"), json.loads(body), complete


def _stream_outcome(lam, fn_name: str, qualifier: str, marker: str):
    try:
        return "served", _stream(lam, fn_name, qualifier, marker)
    except ClientError as exc:
        return "refused", (exc.response["Error"]["Code"], exc.response["Error"].get("Message"))


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A SnapStart version is not invocable while its State reads Pending: a streamed invoke is
    refused with ResourceConflictException naming the state, then serves once the version is Active.
    The refusal is graded for a call begun while the version reads Pending.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/functions-states.html
    """
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    fn_name = ctx.unique_name("sim2real-snap-")
    role_arn = _role(ctx, fn_name)
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn_name}"))

    # A fresh role is not assumable at once; CreateFunction says so with this code until it is.
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn_name, Runtime="python3.13", Role=role_arn, Handler="snap_app.handler",
                Code={"ZipFile": _package()}, Timeout=10,
                SnapStart={"ApplyOn": "PublishedVersions"}, Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn_name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn_name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    control_marker = ctx.unique_name("ctl-")
    executed, payload, complete = _stream(lam, fn_name, "$LATEST", control_marker)
    assert (executed, payload) == ("$LATEST", {"served_by": "$LATEST", "echo": control_marker}), (
        f"$LATEST of the same function should serve the stream; got {executed!r} {payload!r}"
    )
    assert not complete.get("ErrorCode"), f"the control invoke reported an error: {complete!r}"

    published = lam.publish_version(FunctionName=fn_name)
    version = published["Version"]
    # The version keeps snapshotting after a failure elsewhere; let it settle before the delete.
    ctx.on_cleanup(lambda v=version: _wait_left_pending(ctx, lam, fn_name, v))
    assert published["SnapStart"]["ApplyOn"] == "PublishedVersions", (
        f"the published version lost its SnapStart setting: {published['SnapStart']!r}"
    )
    assert published["State"] in ("Pending", "Active"), f"publish reported {published['State']!r}"

    marker = ctx.unique_name("ver-")
    before = _state(lam, fn_name, version)
    outcome, detail = _stream_outcome(lam, fn_name, version, marker)
    after = _state(lam, fn_name, version)
    assert (before, after) in (("Pending", "Pending"), ("Pending", "Active"), ("Active", "Active")), (
        f"the version should go from Pending to Active, never back; read {before!r} then {after!r}"
    )
    pending_refusal = ("refused", (
        "ResourceConflictException",
        "The operation cannot be performed at this time. "
        "The function is currently in the following state: Pending",
    ))
    served = ("served", (version, {"served_by": version, "echo": marker}, None))
    if outcome == "served":
        executed, payload, complete = detail
        got = (outcome, (executed, payload, (complete or {}).get("ErrorCode") or None))
    else:
        got = (outcome, detail)
    if after == "Pending":
        assert got == pending_refusal, (
            f"an invoke between two Pending reads of version {version} should be refused; got {got!r}"
        )
    elif before == "Pending":
        # The version may finish its snapshot while the call is in flight, so either answer is right.
        assert got in (pending_refusal, served), (
            f"an invoke begun while version {version} read Pending should be refused as Pending or "
            f"served by that version without error; got {got!r}"
        )
    else:
        assert got == served, f"an Active version should serve the invoke without error; got {got!r}"

    settled = _wait_left_pending(ctx, lam, fn_name, version)
    assert settled == "Active", f"version {version} left Pending as {settled!r}, not Active"
    executed, payload, complete = _stream(lam, fn_name, version, marker)
    assert (executed, payload) == (version, {"served_by": version, "echo": marker}), (
        f"the Active version should run the same request; got {executed!r} {payload!r}"
    )
    assert not complete.get("ErrorCode"), f"the restored invoke reported an error: {complete!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
