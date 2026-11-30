"""durable-history-reports-failed-child-context-error."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "durable-history-reports-failed-child-context-error"
GROUP = "durable-execution"
SERVICES = ["lambda"]

_DURABLE_POLICIES = (
    "AWSLambdaBasicExecutionRole",
    "AWSLambdaBasicDurableExecutionRolePolicy",
)

# One child context raises a ValueError carrying the event's batch label; its sibling returns.
_SOURCE = '''
from aws_durable_execution_sdk_python import DurableContext, durable_execution


@durable_execution
def handler(event, context: DurableContext):
    label = event["batch"]

    def settle(child):
        raise ValueError(f"batch {label} does not balance")

    def tally(child):
        return {"rows": 3}

    counted = context.run_in_child_context(tally, name="tally")
    try:
        context.run_in_child_context(settle, name="settle")
    except Exception as exc:
        return {"counted": counted, "settle_text": str(exc)}
    return {"counted": counted, "settle_text": None}
'''


_INLINE_DOCUMENTS = {
    "AWSLambdaBasicDurableExecutionRolePolicy": {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": [
                    "logs:CreateLogGroup",
                    "logs:CreateLogStream",
                    "logs:PutLogEvents",
                    "lambda:CheckpointDurableExecution",
                    "lambda:GetDurableExecutionState"
                ],
                "Resource": "*"
            }
        ]
    }
}


_MANAGED_POLICY_ARNS = {"AWSLambdaBasicExecutionRole": "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"}

def _inline_document(ctx, name: str) -> str:
    """The statements of the AWS-managed policy `name`, as an inline policy document."""
    partition = "aws-cn" if ctx.region.startswith("cn-") else "aws-us-gov" if ctx.region.startswith("us-gov-") else "aws"
    return json.dumps(_INLINE_DOCUMENTS[name]).replace("arn:aws:", f"arn:{partition}:")

def _grant_policy(iam, ctx, role: str, name: str) -> None:
    """Attach ``name`` by ARN when it is a common AWS-managed service-role policy, else put it inline."""
    if name in _MANAGED_POLICY_ARNS:
        iam.attach_role_policy(RoleName=role, PolicyArn=_MANAGED_POLICY_ARNS[name])
    else:
        iam.put_role_policy(RoleName=role, PolicyName=name, PolicyDocument=_inline_document(ctx, name))


def _revoke_policy(iam, ctx, role: str, name: str) -> None:
    """Undo ``_grant_policy``: detach the managed policy or delete the inline one."""
    if name in _MANAGED_POLICY_ARNS:
        iam.detach_role_policy(RoleName=role, PolicyArn=_MANAGED_POLICY_ARNS[name])
    else:
        iam.delete_role_policy(RoleName=role, PolicyName=name)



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
                    budget_s: float = 120.0) -> None:
    """Delete ``name`` until several consecutive reads find it absent; a late flush recreates it."""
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


def _package(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", source)
    return buf.getvalue()


def _execution_role(ctx, iam) -> str:
    name = ctx.unique_name("sim2real-dctx-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    for policy in _DURABLE_POLICIES:
        _grant_policy(iam, ctx, name, policy)
        ctx.on_cleanup(_teardown(
            lambda p=policy: _revoke_policy(iam, ctx, name, p), "NoSuchEntity"))
    return arn


def _durable_function(ctx, lam, logs, role_arn: str) -> str:
    fn = ctx.unique_name("sim2real-dctx-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    for attempt in range(8):
        try:
            lam.create_function(
                FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="app.handler",
                Code={"ZipFile": _package(_SOURCE)}, Timeout=60,
                DurableConfig={"ExecutionTimeout": 600, "RetentionPeriodInDays": 1},
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            # A new role is not assumable by Lambda until IAM propagates it.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 1, "MaxAttempts": 120}
    )
    return fn


def _budget_s(ctx, cap_s: float, reserve_s: float) -> float:
    """A wait's timeout: ``cap_s`` cut to the time left less ``reserve_s``, at least half of it."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, max(left - reserve_s, left / 2)))


def _settle(ctx, lam, arn: str, budget_s: float = 240.0) -> dict:
    """GetDurableExecution once the execution reaches a terminal status."""
    timeout_s = _budget_s(ctx, budget_s, 60)
    deadline = time.monotonic() + timeout_s
    status = None
    while True:
        try:
            desc = lam.get_durable_execution(DurableExecutionArn=arn)
            status = desc["Status"]
        except ClientError as exc:
            # A just-started execution may not be readable yet.
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        if status is not None and status != "RUNNING":
            return desc
        if time.monotonic() > deadline:
            if timeout_s < budget_s:
                raise TimeoutError(
                    f"durable execution still {status!r}: the run budget ended first; not graded"
                )
            raise AssertionError(f"durable execution still {status!r} after {budget_s}s")
        time.sleep(2)


def _history(lam, arn: str) -> list:
    events: list = []
    kwargs = {"DurableExecutionArn": arn, "IncludeExecutionData": True}
    while True:
        page = lam.get_durable_execution_history(**kwargs)
        events.extend(page["Events"])
        if not page.get("NextMarker"):
            return events
        kwargs["Marker"] = page["NextMarker"]


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data",
      "depends:aws-managed-policy:AWSLambdaBasicExecutionRole")
def run(ctx) -> None:
    """A child context whose code raises is recorded as ContextFailed with the exception's type and
    message, while a sibling context that returned is ContextSucceeded and the execution succeeds.

    Reference: https://docs.aws.amazon.com/lambda/latest/api/API_GetDurableExecutionHistory.html
    Reference: https://docs.aws.amazon.com/durable-execution/sdk-reference/operations/child-context/
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    fn = _durable_function(ctx, lam, logs, _execution_role(ctx, iam))
    batch = ctx.unique_name("b")
    expected_message = f"batch {batch} does not balance"

    started = lam.invoke(
        FunctionName=fn, Qualifier="$LATEST", InvocationType="Event",
        Payload=json.dumps({"batch": batch}).encode(),
        DurableExecutionName=ctx.unique_name("sim2real-dctx-run-"),
    )
    assert started["StatusCode"] == 202, f"durable Invoke answered {started['StatusCode']!r}"
    arn = started["DurableExecutionArn"]
    ctx.on_cleanup(_teardown(lambda: lam.stop_durable_execution(DurableExecutionArn=arn),
                             "ResourceNotFoundException"))

    desc = _settle(ctx, lam, arn)
    assert desc["Status"] == "SUCCEEDED", (
        f"the handler catches the child failure, so the execution must succeed; got "
        f"{desc['Status']!r} with error {desc.get('Error')!r}"
    )
    result = json.loads(desc["Result"])
    assert result == {"counted": {"rows": 3}, "settle_text": expected_message}, (
        f"execution result does not carry the sibling's value and the raised text: {result!r}"
    )

    events = _history(lam, arn)
    by_name: dict = {}
    for ev in events:
        if ev.get("SubType") == "RunInChildContext":
            by_name.setdefault(ev.get("Name"), []).append(ev)
    assert set(by_name) == {"tally", "settle"}, (
        f"history holds child-context events for {sorted(by_name)!r}, expected tally and settle"
    )

    settle_types = [ev["EventType"] for ev in by_name["settle"]]
    assert settle_types == ["ContextStarted", "ContextFailed"], (
        f"the raising context's events were {settle_types!r}"
    )
    started_ev, failed_ev = by_name["settle"]
    assert failed_ev["Id"] == started_ev["Id"], (
        "ContextFailed does not name the operation ContextStarted opened"
    )
    failure = failed_ev["ContextFailedDetails"]["Error"]
    assert failure == {
        "Payload": {"ErrorType": "ValueError", "ErrorMessage": expected_message},
        "Truncated": False,
    }, f"ContextFailedDetails.Error is {failure!r}"

    tally_types = [ev["EventType"] for ev in by_name["tally"]]
    assert tally_types == ["ContextStarted", "ContextSucceeded"], (
        f"the returning sibling context's events were {tally_types!r}"
    )

    final = events[-1]
    assert final["EventType"] == "ExecutionSucceeded", (
        f"the last history event is {final['EventType']!r}, not ExecutionSucceeded"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
