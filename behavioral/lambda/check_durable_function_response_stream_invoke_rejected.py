"""durable-function-response-stream-invoke-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "durable-function-response-stream-invoke-rejected"
GROUP = "durable-execution"
SERVICES = ["lambda"]

_DURABLE_SRC = '''
from aws_durable_execution_sdk_python import DurableContext, durable_execution


@durable_execution
def lambda_handler(event, context: DurableContext):
    return {"sku": event["sku"], "durable": True}
'''

_PLAIN_SRC = '''
def lambda_handler(event, context):
    return {"sku": event["sku"], "durable": False}
'''

_ROLE_POLICIES = (
    "AWSLambdaBasicDurableExecutionRolePolicy",
    "AWSLambdaBasicExecutionRole",
)
_REFUSAL = (
    "InvalidParameterValueException",
    "You cannot invoke a durable function using response streaming.",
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


def _refused(fn) -> tuple:
    """(code, message) ``fn`` is refused with; raises when it is accepted instead."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message")
    raise AssertionError(f"expected a refusal, but the call was accepted: {result!r}")


def _archive(source: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("sku.py", source)
    return buf.getvalue()


def _execution_role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-dstream-role-")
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


def _deploy(ctx, role_arn: str, prefix: str, source: str, durable: bool) -> str:
    lam = ctx.client("lambda")
    name = ctx.unique_name(prefix)
    extra = {"DurableConfig": {"ExecutionTimeout": 600, "RetentionPeriodInDays": 1}} if durable else {}
    ctx.on_cleanup(lambda: _reap_log_group(ctx.client("logs"), f"/aws/lambda/{name}"))
    # A role created moments ago may not be assumable by Lambda yet.
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name,
                Runtime="python3.13",
                Role=role_arn,
                Handler="sku.lambda_handler",
                Code={"ZipFile": _archive(source)},
                Timeout=30,
                MemorySize=256,
                Tags={"sim2real": CHECK},
                **extra,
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


def _stream(lam, fn: str, sku: str):
    return lam.invoke_with_response_stream(
        FunctionName=fn, Qualifier="$LATEST", Payload=json.dumps({"sku": sku}).encode()
    )


def _durable_names(lam, fn: str) -> list:
    names: list = []
    kwargs = {"FunctionName": fn, "Qualifier": "$LATEST"}
    while True:
        page = lam.list_durable_executions_by_function(**kwargs)
        names.extend(e["DurableExecutionName"] for e in page["DurableExecutions"])
        if not page.get("NextMarker"):
            return names
        kwargs["Marker"] = page["NextMarker"]


@tags("axis:rejection", "cap:c3", "cap:c6", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data",
                "depends:aws-managed-policy:AWSLambdaBasicExecutionRole")
def run(ctx) -> None:
    """InvokeWithResponseStream is refused for a durable function and starts no execution, while
    the same function answers a buffered Invoke and a non-durable twin streams the same handler
    result, so the refusal is pinned to the function being durable.
    """
    lam = ctx.client("lambda")
    role_arn = _execution_role(ctx)
    plain = _deploy(ctx, role_arn, "sim2real-dstream-plain-", _PLAIN_SRC, durable=False)
    durable = _deploy(ctx, role_arn, "sim2real-dstream-dur-", _DURABLE_SRC, durable=True)

    twin = _stream(lam, plain, "sku-twin")
    assert twin["StatusCode"] == 200, f"non-durable stream returned StatusCode {twin['StatusCode']!r}"
    chunks, complete = [], None
    for event in twin["EventStream"]:
        if "PayloadChunk" in event:
            chunks.append(event["PayloadChunk"]["Payload"])
        if "InvokeComplete" in event:
            complete = event["InvokeComplete"]
    assert complete is not None, "the non-durable stream ended without an InvokeComplete event"
    assert "ErrorCode" not in complete, f"the non-durable stream reported {complete.get('ErrorCode')!r}"
    streamed = json.loads(b"".join(chunks))
    assert streamed == {"sku": "sku-twin", "durable": False}, f"the twin streamed {streamed!r}"

    control_name = ctx.unique_name("sim2real-dstream-run-")
    buffered = lam.invoke(
        FunctionName=durable,
        Qualifier="$LATEST",
        DurableExecutionName=control_name,
        Payload=json.dumps({"sku": "sku-buffered"}).encode(),
    )
    assert buffered["StatusCode"] == 200, f"buffered durable invoke returned {buffered['StatusCode']!r}"
    body = json.loads(buffered["Payload"].read())
    assert body == {"sku": "sku-buffered", "durable": True}, f"buffered durable invoke returned {body!r}"

    got = _refused(lambda: _stream(lam, durable, "sku-streamed"))
    assert got == _REFUSAL, f"streaming a durable function returned {got!r}, expected {_REFUSAL!r}"

    names = _durable_names(lam, durable)
    assert names == [control_name], (
        f"expected only the buffered invoke's execution on the durable function, found "
        f"{len(names)} execution(s), control present: {control_name in names}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
