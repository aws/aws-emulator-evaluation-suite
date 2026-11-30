"""cfn-lambda-version-function-arn-attribute-matches-schema-pattern-and-invokes."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cfn-lambda-version-function-arn-attribute-matches-schema-pattern-and-invokes"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

_TAG = {"Key": "sim2real", "Value": CHECK}
_SOURCE = (
    "def handler(event, context):\n"
    "    return {'nonce': event['nonce'], 'arn': context.invoked_function_arn}\n"
)
_WAIT_S = 300.0
# The FunctionArn pattern the AWS::Lambda::Version resource schema publishes.
_ARN_PATTERN = (
    r"^(arn:(aws[a-zA-Z-]*)?:lambda:)?((eusc-)?[a-z]{2}((-gov)|(-iso([a-z]?)))?-[a-z]+-\d{1}:)?"
    r"(\d{12}:)?(function:)?([a-zA-Z0-9-_]+)(:(\$LATEST|[a-zA-Z0-9-_]+))?$"
)


def _template(fn_name: str) -> str:
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "ExecRole": {
                "Type": "AWS::IAM::Role",
                "Properties": {
                    "AssumeRolePolicyDocument": {
                        "Version": "2012-10-17",
                        "Statement": [{
                            "Effect": "Allow",
                            "Principal": {"Service": "lambda.amazonaws.com"},
                            "Action": "sts:AssumeRole",
                        }],
                    },
                    "Tags": [_TAG],
                },
            },
            "Fn": {
                "Type": "AWS::Lambda::Function",
                "Properties": {
                    "FunctionName": fn_name,
                    "Runtime": "python3.13",
                    "Handler": "index.handler",
                    "Role": {"Fn::GetAtt": ["ExecRole", "Arn"]},
                    "Code": {"ZipFile": _SOURCE},
                    "Tags": [_TAG],
                },
            },
            "Ver": {
                "Type": "AWS::Lambda::Version",
                "Properties": {"FunctionName": {"Ref": "Fn"}},
            },
        },
        "Outputs": {
            "VersionArn": {"Value": {"Fn::GetAtt": ["Ver", "FunctionArn"]}},
            "VersionNumber": {"Value": {"Fn::GetAtt": ["Ver", "Version"]}},
            "VersionRef": {"Value": {"Ref": "Ver"}},
        },
    })


def _refusal(fn):
    """``(code, message)`` of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned {result!r}")


def _stack_gone(cfn, stack_id: str) -> None:
    """Delete the stack and wait until it reads DELETE_COMPLETE; any other end raises."""
    try:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ValidationError":
            return
        raise
    if status == "DELETE_COMPLETE":
        return
    cfn.delete_stack(StackName=stack_id)
    deadline = time.monotonic() + _WAIT_S
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status == "DELETE_COMPLETE":
            return
        if status == "DELETE_FAILED" or time.monotonic() > deadline:
            raise AssertionError(f"stack teardown ended at {status!r}")
        time.sleep(3)


def _change_set(ctx, cfn, stack: str, body: str) -> tuple[str, str]:
    """Open a CREATE change set; returns (change set id, stack id) with the stack's delete registered."""
    resp = cfn.create_change_set(
        StackName=stack, ChangeSetName="sim2real-create", ChangeSetType="CREATE",
        TemplateBody=body, Capabilities=["CAPABILITY_IAM"], Tags=[_TAG],
    )
    ctx.on_cleanup(lambda sid=resp["StackId"]: _stack_gone(cfn, sid))
    return resp["Id"], resp["StackId"]


def _settled_change_set(cfn, cs_id: str) -> dict:
    deadline = time.monotonic() + _WAIT_S
    while True:
        cs = cfn.describe_change_set(ChangeSetName=cs_id)
        if cs["Status"] in ("CREATE_COMPLETE", "FAILED"):
            return cs
        if time.monotonic() > deadline:
            raise AssertionError(f"change set still {cs['Status']!r} after {_WAIT_S:.0f}s")
        time.sleep(3)


def _settled_stack(cfn, stack_id: str) -> dict:
    deadline = time.monotonic() + _WAIT_S
    while True:
        stack = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]
        if not stack["StackStatus"].endswith("_IN_PROGRESS"):
            return stack
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {stack['StackStatus']!r} after {_WAIT_S:.0f}s")
        time.sleep(3)


def _validation_errors(cfn, cs_id: str) -> list[tuple]:
    """Each VALIDATION_ERROR event of the change set as (resource, name, path, status)."""
    found = []
    for page in cfn.get_paginator("describe_events").paginate(ChangeSetName=cs_id):
        for ev in page["OperationEvents"]:
            if ev.get("EventType") == "VALIDATION_ERROR":
                found.append((ev.get("LogicalResourceId"), ev.get("ValidationName"),
                              ev.get("ValidationPath"), ev.get("ValidationStatus")))
    return found


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 5.0,
                    budget_s: float = 180.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent; raises past budget."""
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
                raise AssertionError(f"log group still present after {budget_s}s of deletes")
            time.sleep(interval_s)


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:data-plane",
    "concern:deploy",
    "concern:representation",
    "dp:api",
    "plane:control",
    "plane:data",
)
def run(ctx) -> None:
    """An AWS::Lambda::Version's FunctionArn attribute is the qualified ARN of the version it
    published, in the form its resource schema's pattern allows; Ref returns the same ARN, and
    invoking it runs that version.
    """
    cfn = ctx.client("cloudformation")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")

    fn = ctx.unique_name("sim2real-xsvc-verarn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    cs_id, stack_id = _change_set(ctx, cfn, ctx.unique_name("sim2real-xsvc-verarn-"), _template(fn))
    cs = _settled_change_set(cfn, cs_id)
    assert cs["Status"] == "CREATE_COMPLETE", (
        f"the change set ended {cs['Status']!r}: {_validation_errors(cfn, cs_id)!r}"
    )
    cfn.execute_change_set(ChangeSetName=cs_id)
    stack = _settled_stack(cfn, stack_id)
    assert stack["StackStatus"] == "CREATE_COMPLETE", (
        f"the stack ended {stack['StackStatus']!r}, expected CREATE_COMPLETE"
    )
    outputs = {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}
    arn, number = outputs["VersionArn"], outputs["VersionNumber"]

    assert re.fullmatch(_ARN_PATTERN, arn), "FunctionArn does not match the schema's pattern"
    assert number == "1", f"the first published version is numbered {number!r}, expected '1'"
    unqualified = lam.get_function_configuration(FunctionName=fn)["FunctionArn"]
    assert arn == f"{unqualified}:{number}", (
        "FunctionArn must be the function's ARN qualified by the version number "
        f"(got suffix {arn[len(unqualified):]!r})"
    )
    assert outputs["VersionRef"] == arn, "Ref of the version must equal its FunctionArn attribute"

    listed = [
        v["FunctionArn"]
        for page in lam.get_paginator("list_versions_by_function").paginate(FunctionName=fn)
        for v in page["Versions"] if v["Version"] == number
    ]
    assert listed == [arn], f"Lambda lists {len(listed)} version(s) {number!r} with that ARN, expected 1"

    nonce = ctx.unique_name("n-")
    resp = lam.invoke(FunctionName=arn, Payload=json.dumps({"nonce": nonce}).encode())
    assert resp["StatusCode"] == 200 and "FunctionError" not in resp, (
        f"invoking the version ARN failed: {resp.get('FunctionError')!r} "
        f"{resp['Payload'].read()[:300]!r}"
    )
    assert resp["ExecutedVersion"] == number, (
        f"the invocation ran version {resp['ExecutedVersion']!r}, expected {number!r}"
    )
    body = json.loads(resp["Payload"].read())
    assert body["nonce"] == nonce, f"the handler echoed {body.get('nonce')!r}, expected the sent nonce"
    assert body["arn"] == arn, "the handler saw an invoked ARN other than the version's FunctionArn"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
