"""durable-handler-exception-recorded-in-execution-failed-history-event."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "durable-handler-exception-recorded-in-execution-failed-history-event"
GROUP = "durable-execution"
SERVICES = ["lambda"]

_WORKFLOW = '''
from aws_durable_execution_sdk_python import DurableContext, durable_execution, durable_step


class LedgerMismatch(Exception):
    pass


@durable_step
def triple(step_context, amount):
    return amount * 3


@durable_execution
def lambda_handler(event, context: DurableContext):
    total = context.step(triple(event["amount"]))
    if event["reject"]:
        raise LedgerMismatch(f"ledger total {total} does not balance")
    return {"total": total}
'''

_ROLE_POLICIES = (
    "AWSLambdaBasicDurableExecutionRolePolicy",
    "AWSLambdaBasicExecutionRole",
)
_TERMINAL = ("SUCCEEDED", "FAILED", "TIMED_OUT", "STOPPED")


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



def _budget_s(ctx, want: float) -> float:
    left = ctx.time_left()
    return want if left is None else max(5.0, min(want, left - 30.0))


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


def _package(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("workflow.py", source)
    return buf.getvalue()


def _make_role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-dfail-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "lambda.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    for policy in _ROLE_POLICIES:
        _grant_policy(iam, ctx, name, policy)
        ctx.on_cleanup(_teardown(
            lambda p=policy: _revoke_policy(iam, ctx, name, p), "NoSuchEntity"
        ))
    return arn


def _make_durable_function(ctx, role_arn: str) -> str:
    lam = ctx.client("lambda")
    name = ctx.unique_name("sim2real-dfail-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(ctx.client("logs"), f"/aws/lambda/{name}"))
    # A freshly created role can take a few seconds before Lambda is allowed to assume it.
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name,
                Runtime="python3.13",
                Role=role_arn,
                Handler="workflow.lambda_handler",
                Code={"ZipFile": _package(_WORKFLOW)},
                Timeout=30,
                MemorySize=256,
                DurableConfig={"ExecutionTimeout": 300, "RetentionPeriodInDays": 1},
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    return name


def _start(ctx, lam, fn: str, execution_name: str, payload: dict) -> str:
    resp = lam.invoke(
        FunctionName=fn,
        Qualifier="$LATEST",
        InvocationType="Event",
        DurableExecutionName=execution_name,
        Payload=json.dumps(payload).encode(),
    )
    assert resp["StatusCode"] == 202, f"asynchronous start returned {resp['StatusCode']!r}, not 202"
    arn = resp.get("DurableExecutionArn", "")
    expected = (rf"arn:aws[a-z-]*:lambda:{re.escape(ctx.region)}:{re.escape(ctx.account)}:"
                rf"function:{re.escape(fn)}:\$LATEST/durable-execution/{re.escape(execution_name)}/"
                r"[A-Za-z0-9_-]+")
    assert re.fullmatch(expected, arn), (
        f"asynchronous start returned a DurableExecutionArn of length {len(arn)} that is not the "
        f"function's $LATEST execution named {execution_name!r}"
    )
    return arn


def _await_terminal(ctx, lam, arn: str) -> dict:
    deadline = time.monotonic() + _budget_s(ctx, 180.0)
    while True:
        try:
            got = lam.get_durable_execution(DurableExecutionArn=arn)
            if got["Status"] in _TERMINAL:
                return got
        except ClientError as exc:
            # The execution record can trail the accepted asynchronous start briefly.
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        if time.monotonic() > deadline:
            raise AssertionError(f"durable execution never reached a terminal status in time: {arn!r}")
        time.sleep(2)


def _history(lam, arn: str, include_data: bool) -> list:
    events: list = []
    kwargs = {"DurableExecutionArn": arn, "IncludeExecutionData": include_data, "MaxItems": 100}
    while True:
        page = lam.get_durable_execution_history(**kwargs)
        events.extend(page["Events"])
        if not page.get("NextMarker"):
            return events
        kwargs["Marker"] = page["NextMarker"]


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data",
      "depends:aws-managed-policy:AWSLambdaBasicExecutionRole")
def run(ctx) -> None:
    """An exception a durable handler raises after a step fails the execution and is recorded once,
    as an ExecutionFailed history event carrying the exception's type and message, beside the
    step's own StepSucceeded; an identical execution that does not raise records ExecutionSucceeded.
    """
    lam = ctx.client("lambda")
    fn = _make_durable_function(ctx, _make_role(ctx))
    amount = 14
    expected_message = f"ledger total {amount * 3} does not balance"

    ok_arn = _start(ctx, lam, fn, ctx.unique_name("sim2real-dfail-ok-"), {"amount": amount, "reject": False})
    bad_arn = _start(ctx, lam, fn, ctx.unique_name("sim2real-dfail-bad-"), {"amount": amount, "reject": True})

    ok = _await_terminal(ctx, lam, ok_arn)
    assert ok["Status"] == "SUCCEEDED", f"the non-raising execution ended {ok['Status']!r}, not SUCCEEDED"
    ok_events = _history(lam, ok_arn, True)
    ok_types = [e["EventType"] for e in ok_events]
    assert "ExecutionFailed" not in ok_types, f"a succeeding execution recorded ExecutionFailed: {ok_types!r}"
    ok_done = [e for e in ok_events if e["EventType"] == "ExecutionSucceeded"]
    assert len(ok_done) == 1, f"expected one ExecutionSucceeded event, got {ok_types!r}"
    ok_result = json.loads(ok_done[0]["ExecutionSucceededDetails"]["Result"]["Payload"])
    assert ok_result == {"total": amount * 3}, f"succeeded execution recorded result {ok_result!r}"

    bad = _await_terminal(ctx, lam, bad_arn)
    assert bad["Status"] == "FAILED", f"the raising execution ended {bad['Status']!r}, not FAILED"
    bad_events = _history(lam, bad_arn, True)
    bad_types = [e["EventType"] for e in bad_events]
    assert "ExecutionSucceeded" not in bad_types, f"a raising execution recorded success: {bad_types!r}"
    steps = [e for e in bad_events if e["EventType"] == "StepSucceeded"]
    assert len(steps) == 1, f"expected the step before the raise to succeed once, got {bad_types!r}"
    step_result = json.loads(steps[0]["StepSucceededDetails"]["Result"]["Payload"])
    assert step_result == amount * 3, f"the step recorded result {step_result!r}, not {amount * 3}"

    failed = [e for e in bad_events if e["EventType"] == "ExecutionFailed"]
    assert len(failed) == 1, f"expected exactly one ExecutionFailed event, got {bad_types!r}"
    assert bad_types[-1] == "ExecutionFailed", f"ExecutionFailed is not the last event: {bad_types!r}"
    payload = failed[0]["ExecutionFailedDetails"]["Error"]["Payload"]
    assert payload["ErrorType"] == "LedgerMismatch", (
        f"ExecutionFailed ErrorType was {payload.get('ErrorType')!r}, not 'LedgerMismatch'"
    )
    assert payload["ErrorMessage"] == expected_message, (
        f"ExecutionFailed ErrorMessage was {payload.get('ErrorMessage')!r}, not {expected_message!r}"
    )
    assert bad["Error"]["ErrorType"] == payload["ErrorType"], (
        f"GetDurableExecution reports ErrorType {bad['Error'].get('ErrorType')!r} but its history "
        f"records {payload['ErrorType']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
