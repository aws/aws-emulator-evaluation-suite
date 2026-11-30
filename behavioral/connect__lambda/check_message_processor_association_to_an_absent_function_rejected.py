"""message-processor-association-to-an-absent-function-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "message-processor-association-to-an-absent-function-rejected"
GROUP = "rejected"
SERVICES = ["connect", "lambda"]

_PROCESSOR = '''
def handler(event, context):
    content = (event.get("chatContent") or {}).get("content", "")
    return {"status": "PROCESSED",
            "result": {"processedChatContent": {"content": content.upper(),
                                                "contentType": "text/plain"}}}
'''

_LAMBDA_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}
_BASIC = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"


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


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but succeeded: {result!r}")


def _bundle(source):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("processor.py", source)
    return buf.getvalue()


def _remove_role(iam, name):
    try:
        iam.detach_role_policy(RoleName=name, PolicyArn=_BASIC)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
    try:
        iam.delete_role(RoleName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _reap_log_group(logs, name, reads=3, budget_s=40.0):
    """Delete ``name`` until several consecutive reads find it absent."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in found):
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
                raise AssertionError(f"log group {name!r} kept reappearing for {budget_s}s")
            time.sleep(2)


def _processor_function(ctx, iam, lam, logs, name):
    role = ctx.unique_name("sim2real-xsvc-msgproc-role-")
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_LAMBDA_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _remove_role(iam, role))
    iam.attach_role_policy(RoleName=role, PolicyArn=_BASIC)
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    zipped = _bundle(_PROCESSOR)
    for attempt in range(10):
        try:
            arn = lam.create_function(
                FunctionName=name, Runtime="python3.13", Handler="processor.handler",
                Role=role_arn, Code={"ZipFile": zipped}, Timeout=10,
                Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            # The execution role becomes assumable by Lambda shortly after create_role.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=name,
                                               WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return name, arn


def _remove_instance(connect, instance_id, budget_s=50.0):
    """DeleteInstance, then poll until the instance is no longer describable."""
    deadline = time.monotonic() + budget_s
    for attempt in range(10):
        try:
            connect.delete_instance(InstanceId=instance_id)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            # An instance still settling refuses its delete for a moment.
            if code != "InvalidRequestException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    while time.monotonic() < deadline:
        try:
            connect.describe_instance(InstanceId=instance_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"instance still describable {budget_s}s after DeleteInstance")


def _drop_association(connect, instance_id, association_id):
    """Remove the association unless the instance holding it is already gone."""
    try:
        connect.describe_instance(InstanceId=instance_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    try:
        connect.delete_integration_association(
            InstanceId=instance_id, IntegrationAssociationId=association_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _active_instance(ctx, connect):
    alias = ctx.unique_name("sim2real-cx-")
    created = connect.create_instance(
        IdentityManagementType="CONNECT_MANAGED", InstanceAlias=alias,
        InboundCallsEnabled=False, OutboundCallsEnabled=False,
        Tags={"sim2real": CHECK},
    )
    instance_id, instance_arn = created["Id"], created["Arn"]
    ctx.on_cleanup(lambda: _remove_instance(connect, instance_id))
    deadline = time.monotonic() + min(300, max(60, ctx.time_left() - 120))
    status = None
    while time.monotonic() < deadline:
        status = connect.describe_instance(InstanceId=instance_id)["Instance"]["InstanceStatus"]
        if status in ("ACTIVE", "CREATION_FAILED"):
            break
        time.sleep(2)
    assert status == "ACTIVE", f"instance status was {status!r}, expected ACTIVE"
    return instance_id, instance_arn


def _processor_associations(connect, instance_id):
    pages = connect.get_paginator("list_integration_associations").paginate(
        InstanceId=instance_id, IntegrationType="MESSAGE_PROCESSOR")
    return [a for page in pages for a in page["IntegrationAssociationSummaryList"]]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control",
      "depends:aws-managed-policy:AWSLambdaBasicExecutionRole")
def run(ctx) -> None:
    """A MESSAGE_PROCESSOR association naming a Lambda function that does not exist is refused and
    leaves no association; once that function exists the identical request is accepted.

    Reference: https://docs.aws.amazon.com/connect/latest/APIReference/API_CreateIntegrationAssociation.html
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    connect = ctx.client("connect")
    instance_id, _ = _active_instance(ctx, connect)

    fn = ctx.unique_name("sim2real-xsvc-msgproc-")
    fn_arn = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn}"

    def associate():
        return connect.create_integration_association(
            InstanceId=instance_id, IntegrationType="MESSAGE_PROCESSOR", IntegrationArn=fn_arn)

    got = _refusal(associate)
    leaked = _processor_associations(connect, instance_id)
    for a in leaked:
        ctx.on_cleanup(lambda aid=a["IntegrationAssociationId"]: _drop_association(
            connect, instance_id, aid))
    expected = ("ResourceNotFoundException", "Specified resource not found")
    assert got == expected, f"association to an absent function: got {got!r}, expected {expected!r}"
    assert leaked == [], f"the refused association was recorded anyway: {leaked!r}"

    _, created_arn = _processor_function(ctx, iam, lam, logs, fn)
    assert created_arn == fn_arn, "the function was created under a different ARN than requested"
    association_id = associate()["IntegrationAssociationId"]
    ctx.on_cleanup(lambda: _drop_association(connect, instance_id, association_id))
    listed = [a["IntegrationArn"] for a in _processor_associations(connect, instance_id)]
    assert listed == [fn_arn], f"after the function exists the association list is {listed!r}"

    connect.delete_integration_association(
        InstanceId=instance_id, IntegrationAssociationId=association_id)
    # Removed in the body: instance deletion outlasts the teardown budget.
    _remove_instance(connect, instance_id, budget_s=120.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
