"""non-durable-function-runs-every-invoke-despite-reused-execution-name."""
from __future__ import annotations

import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "non-durable-function-runs-every-invoke-despite-reused-execution-name"
GROUP = "invocation"
SERVICES = ["lambda"]

_STAMP = '''
def lambda_handler(event, context):
    return {"label": event["label"], "request": context.aws_request_id}
'''

_DURABLE_STAMP = '''
from aws_durable_execution_sdk_python import DurableContext, durable_execution


@durable_execution
def lambda_handler(event, context: DurableContext):
    return {"label": event["label"]}
'''

_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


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


def _code(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("stamp.py", source)
    return buf.getvalue()


def _basic_role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-ndname-role-")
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
    for policy in (
        "AWSLambdaBasicExecutionRole",
        "AWSLambdaBasicDurableExecutionRolePolicy",
    ):
        _grant_policy(iam, ctx, name, policy)
        ctx.on_cleanup(_teardown(
            lambda p=policy: _revoke_policy(iam, ctx, name, p), "NoSuchEntity"
        ))
    return arn


def _function(ctx, role_arn: str, prefix: str, source: str, **durable) -> str:
    lam = ctx.client("lambda")
    name = ctx.unique_name(prefix)
    ctx.on_cleanup(lambda: _reap_log_group(ctx.client("logs"), f"/aws/lambda/{name}"))
    # Lambda can refuse a just-created role until it becomes assumable.
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name,
                Runtime="python3.13",
                Role=role_arn,
                Handler="stamp.lambda_handler",
                Code={"ZipFile": _code(source)},
                Timeout=15,
                MemorySize=128,
                Tags={"sim2real": CHECK},
                **durable,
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


def _named_sync(lam, fn: str, execution_name: str, label: str) -> dict:
    resp = lam.invoke(
        FunctionName=fn,
        DurableExecutionName=execution_name,
        Payload=json.dumps({"label": label}).encode(),
    )
    assert resp["StatusCode"] == 200, f"named invoke {label!r} returned {resp['StatusCode']!r}"
    assert "FunctionError" not in resp, f"named invoke {label!r} reported {resp.get('FunctionError')!r}"
    assert "DurableExecutionArn" not in resp, (
        f"a non-durable function returned a DurableExecutionArn for invoke {label!r}"
    )
    body = json.loads(resp["Payload"].read())
    assert isinstance(body.get("request"), str) and _UUID.fullmatch(body["request"]), (
        f"named invoke {label!r} returned a request id that is not a lowercase UUID "
        f"(length {len(str(body.get('request')))})"
    )
    return body


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data",
      "depends:aws-managed-policy:AWSLambdaBasicExecutionRole")
def run(ctx) -> None:
    """A non-durable function runs its handler on every Invoke reusing one DurableExecutionName,
    with distinct request ids, and lists no durable execution, while a durable twin invoked under
    that name lists exactly the execution it started.
    """
    lam = ctx.client("lambda")
    role = _basic_role(ctx)
    fn = _function(ctx, role, "sim2real-ndname-fn-", _STAMP)
    twin = _function(ctx, role, "sim2real-ndname-dfn-", _DURABLE_STAMP,
                     DurableConfig={"ExecutionTimeout": 60, "RetentionPeriodInDays": 1})
    shared = ctx.unique_name("sim2real-ndname-run-")

    first = _named_sync(lam, fn, shared, "first")
    second = _named_sync(lam, fn, shared, "second")
    assert first["label"] == "first" and second["label"] == "second", (
        f"the handler saw labels {first['label']!r} and {second['label']!r}, not 'first' and 'second'"
    )
    assert first["request"] != second["request"], (
        "both invokes under one execution name returned the same request id, so the second "
        "call was answered without running the handler"
    )

    durable = lam.invoke(
        FunctionName=twin,
        Qualifier="$LATEST",
        DurableExecutionName=shared,
        Payload=json.dumps({"label": "twin"}).encode(),
    )
    assert durable["StatusCode"] == 200, f"durable twin invoke returned {durable['StatusCode']!r}"
    assert "FunctionError" not in durable, f"durable twin reported {durable.get('FunctionError')!r}"
    twin_body = json.loads(durable["Payload"].read())
    assert twin_body == {"label": "twin"}, f"durable twin returned {twin_body!r}"
    twin_arn = durable.get("DurableExecutionArn", "")
    arn_shape = (rf"arn:aws[a-z-]*:lambda:{re.escape(ctx.region)}:{re.escape(ctx.account)}:"
                 rf"function:{re.escape(twin)}:\$LATEST/durable-execution/{re.escape(shared)}/"
                 r"[A-Za-z0-9_-]+")
    assert re.fullmatch(arn_shape, twin_arn), (
        f"durable twin returned a DurableExecutionArn of length {len(twin_arn)} that is not this "
        f"function's $LATEST execution under name {shared!r}"
    )
    twin_listed = lam.list_durable_executions_by_function(FunctionName=twin, Qualifier="$LATEST")
    twin_runs = twin_listed["DurableExecutions"]
    assert [(e["DurableExecutionName"], e["DurableExecutionArn"]) for e in twin_runs] == [
        (shared, twin_arn)
    ], (
        f"the durable twin lists {len(twin_runs)} execution(s), not exactly the one it started "
        f"under {shared!r}"
    )

    listed = lam.list_durable_executions_by_function(FunctionName=fn)
    assert listed["DurableExecutions"] == [], (
        f"a non-durable function lists {len(listed['DurableExecutions'])} durable execution(s)"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
