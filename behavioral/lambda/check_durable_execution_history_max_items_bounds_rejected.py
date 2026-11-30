"""durable-execution-history-max-items-bounds-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "durable-execution-history-max-items-bounds-rejected"
GROUP = "validation"
SERVICES = ["lambda"]

_SOURCE = '''
from aws_durable_execution_sdk_python import DurableContext, durable_execution


@durable_execution
def handler(event, context: DurableContext):
    first = context.step(lambda _: event["a"] * 3, name="triple")
    second = context.step(lambda _: first + event["b"], name="add")
    return {"total": second}
'''

_POLICIES = (
    "AWSLambdaBasicDurableExecutionRolePolicy",
    "AWSLambdaBasicExecutionRole",
)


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
    """Delete log group ``name`` until consecutive reads find it absent; raise if it keeps returning."""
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
                raise AssertionError(f"log group {name!r} still present after {budget_s}s of deletes")
            time.sleep(interval_s)


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it returned {result!r}")


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("durable_app.py", _SOURCE)
    return buf.getvalue()


def _make_role(ctx, iam) -> str:
    name = ctx.unique_name("sim2real-behav-dhmi-")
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
    for policy in _POLICIES:
        _grant_policy(iam, ctx, name, policy)
        ctx.on_cleanup(_teardown(
            lambda p=policy: _revoke_policy(iam, ctx, name, p), "NoSuchEntity"))
    return arn


def _create_function(lam, name: str, role_arn: str) -> None:
    # A new role is refused until IAM has propagated it; no read reports that, so retry the create.
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=role_arn,
                Handler="durable_app.handler", Code={"ZipFile": _package()},
                Timeout=60, MemorySize=256,
                DurableConfig={"ExecutionTimeout": 300, "RetentionPeriodInDays": 1},
                Tags={"sim2real": CHECK},
            )
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))


def _execution(lam, arn: str):
    """The execution, or None while a just-started execution is not yet readable."""
    try:
        return lam.get_durable_execution(DurableExecutionArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
        return None


def _budget_s(ctx, cap_s: float, reserve_s: float) -> float:
    """A wait's timeout: ``cap_s`` cut to the time left less ``reserve_s``, at least half of it."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, max(left - reserve_s, left / 2)))


def _poll(read, done, *, budget_s: float, what: str, cap_s: float | None = None):
    deadline = time.monotonic() + budget_s
    last = None
    while True:
        last = read()
        if done(last):
            return last
        if time.monotonic() > deadline:
            if cap_s is not None and budget_s < cap_s:
                raise TimeoutError(f"{what} not reached: the run budget ended first; not graded")
            raise AssertionError(f"{what} not reached within {budget_s}s; last read {last!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data",
      "depends:aws-managed-policy:AWSLambdaBasicExecutionRole")
def run(ctx) -> None:
    """GetDurableExecutionHistory takes a MaxItems from 0 to 1000: 1000, and 0 (the default page),
    each return a short finished execution's whole history in one page with no NextMarker, and
    1001 or -1 is refused with a ValidationException naming the bound.
    Reference: https://docs.aws.amazon.com/lambda/latest/api/API_GetDurableExecutionHistory.html
    """
    lam = ctx.client("lambda")
    raw = ctx.client("lambda", config=Config(parameter_validation=False))
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    fn = ctx.unique_name("sim2real-behav-dhmi-fn-")

    role_arn = _make_role(ctx, iam)
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    _create_function(lam, fn, role_arn)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=fn,
                                              WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    started = lam.invoke(
        FunctionName=fn, Qualifier="$LATEST", InvocationType="Event",
        Payload=json.dumps({"a": 5, "b": 4}).encode(),
        DurableExecutionName=ctx.unique_name("hist-"),
    )
    assert started["StatusCode"] == 202, f"async durable invoke answered {started['StatusCode']!r}"
    arn = started.get("DurableExecutionArn")
    assert arn, f"the durable invoke returned no DurableExecutionArn: {sorted(started)!r}"

    final = _poll(lambda: _execution(lam, arn),
                  lambda e: e is not None and e["Status"] in ("SUCCEEDED", "FAILED", "TIMED_OUT", "STOPPED"),
                  budget_s=_budget_s(ctx, 240.0, 90), what="a terminal execution status",
                  cap_s=240.0)
    assert final["Status"] == "SUCCEEDED", f"the two-step execution ended {final['Status']!r}"

    at_max = _poll(lambda: lam.get_durable_execution_history(DurableExecutionArn=arn, MaxItems=1000),
                   lambda r: any("ExecutionSucceededDetails" in e for e in r["Events"]),
                   budget_s=60.0, what="the ExecutionSucceeded history event")
    events = at_max["Events"]
    assert "NextMarker" not in at_max, (
        f"MaxItems=1000 over {len(events)} events still returned a NextMarker"
    )
    assert "ExecutionStartedDetails" in events[0], f"first event keys {sorted(events[0])!r}"
    assert "ExecutionSucceededDetails" in events[-1], f"last event keys {sorted(events[-1])!r}"
    ids = [e["EventId"] for e in events]

    # MaxItems=0 selects the default page of 100 events, which holds this whole short history.
    at_zero = lam.get_durable_execution_history(DurableExecutionArn=arn, MaxItems=0)
    assert [e["EventId"] for e in at_zero["Events"]] == ids, (
        f"MaxItems=0 returned event ids {[e['EventId'] for e in at_zero['Events']]!r}, "
        f"expected the full history {ids!r}"
    )
    assert "NextMarker" not in at_zero, (
        f"MaxItems=0 over {len(ids)} events still returned a NextMarker"
    )

    over = _refusal(lambda: lam.get_durable_execution_history(DurableExecutionArn=arn,
                                                              MaxItems=1001))
    assert over == (
        "ValidationException",
        "1 validation error detected: Value '1001' at 'maxItems' failed to satisfy constraint: "
        "Member must have value less than or equal to 1000",
    ), f"MaxItems=1001 was refused with {over!r}"

    under = _refusal(lambda: raw.get_durable_execution_history(DurableExecutionArn=arn,
                                                               MaxItems=-1))
    assert under == (
        "ValidationException",
        "1 validation error detected: Value '-1' at 'maxItems' failed to satisfy constraint: "
        "Member must have value greater than or equal to 0",
    ), f"MaxItems=-1 was refused with {under!r}"

    again = lam.get_durable_execution_history(DurableExecutionArn=arn, MaxItems=1000)
    assert [e["EventId"] for e in again["Events"]] == ids, (
        f"after the refusals MaxItems=1000 returned ids {[e['EventId'] for e in again['Events']]!r},"
        f" expected {ids!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
