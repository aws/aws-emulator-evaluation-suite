"""associating-a-deleted-function-with-an-instance-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "associating-a-deleted-function-with-an-instance-rejected"
GROUP = "lambda-association"
SERVICES = ["connect", "lambda"]

_EXEC_POLICY = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
_LAMBDA_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})
_LOOKUP = "def handler(event, context):\n    return {'queue': 'billing'}\n"


def _teardown(undo, *not_found):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _archive():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("lookup.py", _LOOKUP)
    return buf.getvalue()


def _unlink_role(iam, name):
    _teardown(lambda: iam.detach_role_policy(RoleName=name, PolicyArn=_EXEC_POLICY),
              "NoSuchEntity")()
    _teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity")()


def _lookup_function(lam, name, role_arn):
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.13", Handler="lookup.handler",
                Role=role_arn, Code={"ZipFile": _archive()}, Timeout=5,
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            # A just-created execution role is briefly not assumable by Lambda.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return name, arn


def _close_instance(connect, instance_id, budget_s=50.0):
    """DeleteInstance, then wait until the instance no longer describes."""
    for attempt in range(10):
        try:
            connect.delete_instance(InstanceId=instance_id)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            # A just-activated instance can refuse its delete for a moment.
            if code != "InvalidRequestException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    deadline = time.monotonic() + budget_s
    while time.monotonic() < deadline:
        try:
            connect.describe_instance(InstanceId=instance_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"instance still describable {budget_s}s after DeleteInstance")


def _open_instance(ctx, connect):
    created = connect.create_instance(
        IdentityManagementType="CONNECT_MANAGED", InstanceAlias=ctx.unique_name("sim2real-flow-"),
        InboundCallsEnabled=False, OutboundCallsEnabled=False, Tags={"sim2real": CHECK},
    )
    instance_id = created["Id"]
    ctx.on_cleanup(lambda: _close_instance(connect, instance_id))
    left = ctx.time_left()
    left = 900.0 if left is None else left
    deadline = time.monotonic() + min(300, max(60, left - 150))
    status = None
    while time.monotonic() < deadline:
        status = connect.describe_instance(InstanceId=instance_id)["Instance"]["InstanceStatus"]
        if status in ("ACTIVE", "CREATION_FAILED"):
            break
        time.sleep(2)
    assert status == "ACTIVE", f"instance status was {status!r}, expected ACTIVE"
    return instance_id


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but succeeded: {result!r}")


def _associated(connect, instance_id):
    pages = connect.get_paginator("list_lambda_functions").paginate(InstanceId=instance_id)
    return {arn for page in pages for arn in page["LambdaFunctions"]}


def _connect_grants(lam, name):
    """Actions the function's resource policy grants to the Connect service principal."""
    try:
        policy = json.loads(lam.get_policy(FunctionName=name)["Policy"])
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return []
        raise
    return sorted(s["Action"] for s in policy["Statement"]
                  if s.get("Principal", {}).get("Service") == "connect.amazonaws.com")


def _drop_function_until_gone(lam, name):
    lam.delete_function(FunctionName=name)
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        try:
            lam.get_function(FunctionName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"function {name!r} still readable 60s after DeleteFunction")


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control",
      "depends:aws-managed-policy:AWSLambdaBasicExecutionRole")
def run(ctx) -> None:
    """AssociateLambdaFunction resolves the function in Lambda: a deleted function's ARN is refused
    and left unlisted, and the identical call succeeds once the function exists again.

    Reference: https://docs.aws.amazon.com/connect/latest/adminguide/connect-lambda-functions.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    connect = ctx.client("connect")

    role = ctx.unique_name("sim2real-xsvc-assoc-exec-")
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=_LAMBDA_TRUST,
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(lambda: _unlink_role(iam, role))
    iam.attach_role_policy(RoleName=role, PolicyArn=_EXEC_POLICY)
    fn = ctx.unique_name("sim2real-xsvc-assoc-")
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    fn_name, fn_arn = _lookup_function(lam, fn, role_arn)
    _drop_function_until_gone(lam, fn_name)

    instance_id = _open_instance(ctx, connect)
    ctx.on_cleanup(_teardown(
        lambda: connect.disassociate_lambda_function(InstanceId=instance_id, FunctionArn=fn_arn),
        "ResourceNotFoundException"))
    got = _refusal(lambda: connect.associate_lambda_function(
        InstanceId=instance_id, FunctionArn=fn_arn))
    expected = ("ResourceNotFoundException", "Specified resource not found")
    assert got == expected, f"associating a deleted function: got {got!r}, expected {expected!r}"
    assert fn_arn not in _associated(connect, instance_id), "the refused function is listed"

    _, recreated = _lookup_function(lam, fn, role_arn)
    assert recreated == fn_arn, "the recreated function was given a different ARN"
    connect.associate_lambda_function(InstanceId=instance_id, FunctionArn=fn_arn)
    assert fn_arn in _associated(connect, instance_id), "the recreated function is not listed"
    grants = _connect_grants(lam, fn)
    assert "lambda:InvokeFunction" in grants, (
        f"the association granted Connect {grants!r} on the function, not invoke")

    # Removed in the body: instance deletion outlasts the teardown budget.
    connect.disassociate_lambda_function(InstanceId=instance_id, FunctionArn=fn_arn)
    _close_instance(connect, instance_id, budget_s=120.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
