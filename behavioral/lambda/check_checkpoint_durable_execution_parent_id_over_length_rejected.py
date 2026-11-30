"""checkpoint-durable-execution-parent-id-over-length-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "checkpoint-durable-execution-parent-id-over-length-rejected"
GROUP = "durable-execution"
SERVICES = ["lambda"]

_SOURCE = """
import json

import boto3
from botocore.exceptions import ClientError

OUTER = "o" * 64


def handler(event, context):
    client = boto3.client("lambda")
    arn = event["DurableExecutionArn"]
    token = event["CheckpointToken"]
    seen = {}
    try:
        client.checkpoint_durable_execution(
            DurableExecutionArn=arn, CheckpointToken=token,
            Updates=[{"Id": "inner-over", "ParentId": OUTER + "o", "Type": "STEP",
                      "Action": "START", "Name": "over"}],
        )
        seen["over"] = ["accepted", ""]
    except ClientError as exc:
        seen["over"] = [exc.response["Error"]["Code"], exc.response["Error"]["Message"]]
    token = client.checkpoint_durable_execution(
        DurableExecutionArn=arn, CheckpointToken=token,
        Updates=[
            {"Id": OUTER, "Type": "CONTEXT", "Action": "START", "Name": "outer"},
            {"Id": "inner-ok", "ParentId": OUTER, "Type": "STEP", "Action": "START",
             "Name": "inner"},
        ],
    )["CheckpointToken"]
    client.checkpoint_durable_execution(
        DurableExecutionArn=arn, CheckpointToken=token,
        Updates=[
            {"Id": "inner-ok", "ParentId": OUTER, "Type": "STEP", "Action": "SUCCEED",
             "Name": "inner", "Payload": json.dumps("done")},
            {"Id": OUTER, "Type": "CONTEXT", "Action": "SUCCEED", "Name": "outer",
             "Payload": json.dumps("done")},
        ],
    )
    return {"Status": "SUCCEEDED", "Result": json.dumps(seen)}
"""
_POLICIES = (
    "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole",
    "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicDurableExecutionRolePolicy",
)
_PARENT_MAX = 64
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", _SOURCE)
    return buf.getvalue()


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 5.0,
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
                raise AssertionError(f"log group {name} kept reappearing for {budget_s}s")
            time.sleep(interval_s)


def _detach_and_delete_role(iam, role: str) -> None:
    for arn in _POLICIES:
        try:
            iam.detach_role_policy(RoleName=role, PolicyArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise
    _teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity")()


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Inside a running durable execution, a checkpoint whose ParentId is 65 characters is refused
    and leaves no operation, while a child under a 64-character parent id is checkpointed.
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")

    role = ctx.unique_name("sim2real-ckpar-role-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _detach_and_delete_role(iam, role))
    for arn in _POLICIES:
        iam.attach_role_policy(RoleName=role, PolicyArn=arn)

    fn = ctx.unique_name("sim2real-ckpar-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    # A freshly created role is not assumable by Lambda at once; CreateFunction says so.
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="app.handler",
                Code={"ZipFile": _package()}, Timeout=60, Tags={"sim2real": CHECK},
                DurableConfig={"ExecutionTimeout": 120, "RetentionPeriodInDays": 1},
            )
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn, WaiterConfig={"Delay": 1, "MaxAttempts": 120}
    )
    version = lam.publish_version(FunctionName=fn)["Version"]

    out = lam.invoke(FunctionName=fn, Qualifier=version, Payload=b"{}")
    seen = json.loads(out["Payload"].read())
    assert "FunctionError" not in out, f"the durable handler failed: {seen!r}"
    over = "o" * (_PARENT_MAX + 1)
    expected = (
        f"1 validation error detected: Value '{over}' at 'updates.1.member.parentId' failed to "
        f"satisfy constraint: Member must have length less than or equal to {_PARENT_MAX}"
    )
    assert seen.get("over") == ["ValidationException", expected], (
        f"a {_PARENT_MAX + 1}-character ParentId was answered {seen.get('over')!r}"
    )

    execution = out["DurableExecutionArn"]
    status = lam.get_durable_execution(DurableExecutionArn=execution)["Status"]
    assert status == "SUCCEEDED", f"the durable execution ended {status!r}"
    pages = lam.get_paginator("get_durable_execution_history").paginate(
        DurableExecutionArn=execution
    )
    events = [e for page in pages for e in page["Events"]]
    ids = {e.get("Id") for e in events}
    assert "inner-over" not in ids, "the refused checkpoint still recorded an operation"
    children = [e for e in events if e.get("Id") == "inner-ok"]
    assert children and all(e.get("ParentId") == "o" * _PARENT_MAX for e in children), (
        f"the child under a {_PARENT_MAX}-character parent was recorded as "
        f"{[(e.get('EventType'), e.get('ParentId')) for e in children]!r}"
    )
    assert {e.get("EventType") for e in children} >= {"StepStarted", "StepSucceeded"}, (
        f"child events were {[e.get('EventType') for e in children]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
