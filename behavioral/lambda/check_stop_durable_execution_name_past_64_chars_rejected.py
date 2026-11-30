"""stop-durable-execution-name-past-64-chars-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stop-durable-execution-name-past-64-chars-rejected"
GROUP = "durable-execution"
SERVICES = ["lambda"]

_DURABLE_POLICIES = (
    "AWSLambdaBasicExecutionRole",
    "AWSLambdaBasicDurableExecutionRolePolicy",
)

# The handler parks in a long durable wait, so the execution stays RUNNING until stopped.
_SOURCE = '''
from aws_durable_execution_sdk_python import DurableContext, durable_execution
from aws_durable_execution_sdk_python.config import Duration


@durable_execution
def handler(event, context: DurableContext):
    context.wait(Duration.from_seconds(500), name="hold")
    return {"held": True}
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
    name = ctx.unique_name("sim2real-dsiv-role-")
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
    fn = ctx.unique_name("sim2real-dsiv-fn-")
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


def _first_status(ctx, lam, arn: str, budget_s: float = 120.0) -> str:
    """The status of a just-started execution, once GetDurableExecution can read it."""
    timeout_s = _budget_s(ctx, budget_s, 60)
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            status = lam.get_durable_execution(DurableExecutionArn=arn)["Status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            status = None
        if status is not None:
            return status
        if time.monotonic() > deadline:
            if timeout_s < budget_s:
                raise TimeoutError(
                    "execution never became readable: the run budget ended first; not graded"
                )
            raise AssertionError(f"execution never became readable within {budget_s}s")
        time.sleep(2)


def _refusal(fn) -> tuple:
    """(code, message) of the ClientError ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _start_parked(ctx, lam, fn: str, prefix: str) -> str:
    started = lam.invoke(
        FunctionName=fn, Qualifier="$LATEST", InvocationType="Event", Payload=b"{}",
        DurableExecutionName=ctx.unique_name(prefix),
    )
    assert started["StatusCode"] == 202, f"durable Invoke answered {started['StatusCode']!r}"
    arn = started["DurableExecutionArn"]
    ctx.on_cleanup(_teardown(lambda: lam.stop_durable_execution(DurableExecutionArn=arn),
                             "ResourceNotFoundException"))
    return arn


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "dp:api", "plane:data",
      "depends:aws-managed-policy:AWSLambdaBasicExecutionRole")
def run(ctx) -> None:
    """StopDurableExecution refuses an ARN whose execution name exceeds 64 characters as an invalid
    durable execution ARN, while a 64-character name is merely not found.

    Reference: https://docs.aws.amazon.com/lambda/latest/api/API_StopDurableExecution.html
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    fn = _durable_function(ctx, lam, logs, _execution_role(ctx, iam))
    live = _start_parked(ctx, lam, fn, "sim2real-dsiv-run-")
    assert _first_status(ctx, lam, live) == "RUNNING", "the parked execution is not RUNNING"

    qualified, _, rest = live.partition("/durable-execution/")
    _, _, live_id = rest.partition("/")

    at_limit = f"{qualified}/durable-execution/{'n' * 64}/{live_id}"
    got = _refusal(lambda: lam.stop_durable_execution(DurableExecutionArn=at_limit))
    assert got == ("ResourceNotFoundException", "Durable Execution does not exist"), (
        f"a 64-character execution name is valid and unknown, but stopping it answered {got!r}"
    )

    past_limit = f"{qualified}/durable-execution/{'n' * 65}/{live_id}"
    code, message = _refusal(lambda: lam.stop_durable_execution(DurableExecutionArn=past_limit))
    assert code == "InvalidParameterValueException", (
        f"a 65-character execution name answered code {code!r}, not InvalidParameterValueException"
    )
    assert (message or "").startswith("Invalid durable execution arn:"), (
        f"the 65-character refusal message does not open with the invalid-ARN prefix: {message!r}"
    )

    still = lam.get_durable_execution(DurableExecutionArn=live)["Status"]
    assert still == "RUNNING", f"the refused stops changed the live execution to {still!r}"

    stopped = lam.stop_durable_execution(DurableExecutionArn=live)
    assert "StopTimestamp" in stopped, f"StopDurableExecution answered {stopped!r}"
    after = lam.get_durable_execution(DurableExecutionArn=live)["Status"]
    assert after == "STOPPED", f"the live execution reads {after!r} after a successful stop"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
