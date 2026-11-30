"""durable-dry-run-starts-no-execution-and-leaves-name-free."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "durable-dry-run-starts-no-execution-and-leaves-name-free"
GROUP = "durable-execution"
SERVICES = ["lambda"]

_TALLY = '''
from aws_durable_execution_sdk_python import DurableContext, durable_execution, durable_step


@durable_step
def add(step_context, values):
    return sum(values)


@durable_execution
def lambda_handler(event, context: DurableContext):
    return {"sum": context.step(add(event["values"]))}
'''

_ROLE_POLICIES = (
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


def _bundle(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("tally.py", source)
    return buf.getvalue()


def _assumable_role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-ddry-role-")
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


def _durable_function(ctx, role_arn: str) -> str:
    lam = ctx.client("lambda")
    name = ctx.unique_name("sim2real-ddry-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(ctx.client("logs"), f"/aws/lambda/{name}"))
    # The new role can be briefly unassumable by Lambda; retry only that refusal.
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name,
                Runtime="python3.13",
                Role=role_arn,
                Handler="tally.lambda_handler",
                Code={"ZipFile": _bundle(_TALLY)},
                Timeout=30,
                MemorySize=256,
                DurableConfig={"ExecutionTimeout": 600, "RetentionPeriodInDays": 1},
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


def _executions(lam, fn: str) -> list:
    found: list = []
    kwargs = {"FunctionName": fn, "Qualifier": "$LATEST"}
    while True:
        page = lam.list_durable_executions_by_function(**kwargs)
        found.extend(page["DurableExecutions"])
        if not page.get("NextMarker"):
            return found
        kwargs["Marker"] = page["NextMarker"]


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data",
      "depends:aws-managed-policy:AWSLambdaBasicExecutionRole")
def run(ctx) -> None:
    """A DryRun Invoke of a durable function answers 204 with an empty body, records no execution
    and leaves its DurableExecutionName unused, so a real Invoke under that name then runs once
    and returns the workflow's result.
    """
    lam = ctx.client("lambda")
    fn = _durable_function(ctx, _assumable_role(ctx))
    execution_name = ctx.unique_name("sim2real-ddry-run-")
    values = [4, 9, 16]
    payload = json.dumps({"values": values}).encode()

    dry = lam.invoke(
        FunctionName=fn,
        Qualifier="$LATEST",
        InvocationType="DryRun",
        DurableExecutionName=execution_name,
        Payload=payload,
    )
    assert dry["StatusCode"] == 204, f"DryRun of a durable function returned {dry['StatusCode']!r}"
    assert "DurableExecutionArn" not in dry, (
        f"DryRun returned a DurableExecutionArn of length {len(dry.get('DurableExecutionArn', ''))}"
    )
    dry_body = dry["Payload"].read()
    assert dry_body == b"", f"DryRun returned a body: {dry_body[:200]!r}"
    after_dry = _executions(lam, fn)
    assert after_dry == [], f"DryRun left {len(after_dry)} durable execution(s) on the function"

    real = lam.invoke(
        FunctionName=fn,
        Qualifier="$LATEST",
        DurableExecutionName=execution_name,
        Payload=payload,
    )
    assert real["StatusCode"] == 200, f"the real invoke returned {real['StatusCode']!r}"
    assert "FunctionError" not in real, f"the real invoke reported {real.get('FunctionError')!r}"
    real_arn = real.get("DurableExecutionArn", "")
    arn_form = (rf"arn:aws[a-z-]*:lambda:{re.escape(ctx.region)}:{re.escape(ctx.account)}:"
                rf"function:{re.escape(fn)}:\$LATEST/durable-execution/{re.escape(execution_name)}/"
                r"[A-Za-z0-9_-]+")
    assert re.fullmatch(arn_form, real_arn), (
        f"the real invoke returned a DurableExecutionArn of length {len(real_arn)} that is not the "
        f"function's $LATEST execution named {execution_name!r}"
    )
    result = json.loads(real["Payload"].read())
    assert result == {"sum": sum(values)}, f"the real invoke returned {result!r}, not sum {sum(values)}"
    after_real = _executions(lam, fn)
    named = [e for e in after_real if e["DurableExecutionName"] == execution_name]
    assert len(after_real) == 1 and len(named) == 1, (
        f"expected exactly one execution under the dry-run name, found {len(after_real)} in all and "
        f"{len(named)} under that name"
    )
    assert named[0]["DurableExecutionArn"] == real["DurableExecutionArn"], (
        "the listed execution is not the one the real invoke reported"
    )
    # The recorded status can trail the synchronous answer; poll it to a terminal value.
    deadline = time.monotonic() + 60
    while True:
        detail = lam.get_durable_execution(DurableExecutionArn=real["DurableExecutionArn"])
        if detail["Status"] != "RUNNING" or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert detail["Status"] == "SUCCEEDED", f"the returned execution reads {detail['Status']!r}"
    assert detail["DurableExecutionName"] == execution_name, (
        f"the execution carries name {detail['DurableExecutionName']!r}, not {execution_name!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
