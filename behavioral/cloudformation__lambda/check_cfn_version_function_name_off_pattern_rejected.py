"""cfn-version-function-name-off-pattern-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cfn-version-function-name-off-pattern-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

_TAG = [{"Key": "sim2real", "Value": CHECK}]
_SOURCE = (
    "import os\n"
    "def handler(event, context):\n"
    "    return {'version': os.environ['AWS_LAMBDA_FUNCTION_VERSION'], 'seen': event.get('probe')}\n"
)
_WAIT_CAP_S = 300.0


def _stack_body(function_name: str, version_target: str) -> str:
    """Role, function and a Version naming its function by the literal ``version_target``."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "ExecRole": {
                "Type": "AWS::IAM::Role",
                "Properties": {
                    "AssumeRolePolicyDocument": {
                        "Version": "2012-10-17",
                        "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                                       "Principal": {"Service": "lambda.amazonaws.com"}}],
                    },
                    "Tags": _TAG,
                },
            },
            "Handler": {
                "Type": "AWS::Lambda::Function",
                "Properties": {
                    "FunctionName": function_name,
                    "Runtime": "python3.13",
                    "Handler": "index.handler",
                    "Role": {"Fn::GetAtt": ["ExecRole", "Arn"]},
                    "Code": {"ZipFile": _SOURCE},
                    "MemorySize": 128,
                    "Timeout": 15,
                    "Tags": _TAG,
                },
            },
            "Published": {
                "Type": "AWS::Lambda::Version",
                "DependsOn": "Handler",
                "Properties": {"FunctionName": version_target, "Description": "sim2real version"},
            },
        },
    })


def _refusal(fn):
    """``(code, message)`` of the ClientError ``fn`` raises; an unexpected success raises."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call returned {got!r}")


def _settled(ctx, cfn, stack_id: str) -> dict:
    """The stack once no operation is in progress on it."""
    left = ctx.time_left()
    cap = _WAIT_CAP_S if left is None else max(1.0, min(_WAIT_CAP_S, left - 5.0))
    deadline = time.monotonic() + cap
    while True:
        stack = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]
        if not stack["StackStatus"].endswith("_IN_PROGRESS"):
            return stack
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {stack['StackStatus']!r} after {cap:.0f}s")
        time.sleep(3)


def _resource_events(cfn, stack_id: str) -> list[tuple]:
    rows = []
    for page in cfn.get_paginator("describe_stack_events").paginate(StackName=stack_id):
        rows.extend((e["LogicalResourceId"], e["ResourceStatus"]) for e in page["StackEvents"])
    return rows


def _validation_rows(cfn, stack_id: str) -> set[tuple]:
    """``(logical id, name, status, failure mode, path)`` of each failed validation event."""
    rows, token = set(), None
    while True:
        kw = {"StackName": stack_id, **({"NextToken": token} if token else {})}
        page = cfn.describe_events(**kw)
        for e in page.get("OperationEvents", []):
            if e.get("ValidationStatus") == "FAILED":
                rows.add((e.get("LogicalResourceId"), e.get("ValidationName"),
                          e.get("ValidationStatus"), e.get("ValidationFailureMode"),
                          e.get("ValidationPath")))
        token = page.get("NextToken")
        if not token:
            return rows


def _drop_stack(ctx, cfn, stack_id: str) -> None:
    try:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    except ClientError as exc:
        if "does not exist" in exc.response["Error"].get("Message", ""):
            return
        raise
    if status == "DELETE_COMPLETE":
        return
    if status.endswith("_IN_PROGRESS"):
        _settled(ctx, cfn, stack_id)
    cfn.delete_stack(StackName=stack_id)
    final = _settled(ctx, cfn, stack_id)["StackStatus"]
    if final != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {final!r}")


def _purge_log_group(logs, name: str, budget_s: float = 150.0) -> None:
    """Delete ``name`` until three reads in a row find it gone; a late log flush can recreate it."""
    deadline = time.monotonic() + budget_s
    clean = 0
    while clean < 3:
        found = [g for g in logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
                 if g["logGroupName"] == name]
        if found:
            clean = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            clean += 1
        if clean < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} kept reappearing for {budget_s}s")
            time.sleep(5)


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """AWS::Lambda::Version refuses a FunctionName outside its documented pattern before any
    resource is provisioned; the same stack naming the function plainly publishes version 1.

    Reference:
    https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-lambda-version.html
    """
    cfn = ctx.client("cloudformation")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")

    # Positive control: the function named by its bare name.
    ok_fn = ctx.unique_name("sim2real-xsvc-verok-")
    ok_stack = ctx.unique_name("sim2real-xsvc-verok-stk-")
    ctx.on_cleanup(lambda: _purge_log_group(logs, f"/aws/lambda/{ok_fn}"))
    ok_id = cfn.create_stack(StackName=ok_stack, TemplateBody=_stack_body(ok_fn, ok_fn),
                             Capabilities=["CAPABILITY_IAM"], Tags=_TAG)["StackId"]
    ctx.on_cleanup(lambda: _drop_stack(ctx, cfn, ok_id))
    status = _settled(ctx, cfn, ok_id)["StackStatus"]
    assert status == "CREATE_COMPLETE", f"the control stack ended {status!r}"

    versions = {
        v["Version"]
        for page in lam.get_paginator("list_versions_by_function").paginate(FunctionName=ok_fn)
        for v in page["Versions"]
    }
    assert versions == {"$LATEST", "1"}, f"the control function lists versions {sorted(versions)!r}"
    out = lam.invoke(FunctionName=ok_fn, Qualifier="1", Payload=json.dumps({"probe": "v1"}).encode())
    body = json.loads(out["Payload"].read())
    assert out.get("FunctionError") is None and body == {"version": "1", "seen": "v1"}, (
        f"invoking version 1 answered FunctionError={out.get('FunctionError')!r} body={body!r}"
    )

    # The one broken thing: the Version names its function with a '.' the pattern excludes.
    bad_fn = ctx.unique_name("sim2real-xsvc-verbad-")
    bad_stack = ctx.unique_name("sim2real-xsvc-verbad-stk-")
    ctx.on_cleanup(lambda: _purge_log_group(logs, f"/aws/lambda/{bad_fn}"))
    bad_id = cfn.create_stack(StackName=bad_stack,
                              TemplateBody=_stack_body(bad_fn, f"{bad_fn}.live"),
                              Capabilities=["CAPABILITY_IAM"], Tags=_TAG)["StackId"]
    ctx.on_cleanup(lambda: _drop_stack(ctx, cfn, bad_id))
    status = _settled(ctx, cfn, bad_id)["StackStatus"]
    assert status == "ROLLBACK_COMPLETE", f"the off-pattern stack ended {status!r}"

    rows = _validation_rows(cfn, bad_id)
    want = {("Published", "PROPERTY_VALIDATION", "FAILED", "FAIL",
             "/Resources/Published/Properties/FunctionName")}
    assert rows == want, f"failed validations were {sorted(rows)!r}, expected {sorted(want)!r}"

    touched = sorted({lid for lid, _ in _resource_events(cfn, bad_id) if lid != bad_stack})
    assert touched == [], f"validation must stop before provisioning, yet events name {touched!r}"

    got = _refusal(lambda: lam.get_function(FunctionName=bad_fn))
    arn = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{bad_fn}"
    assert got == ("ResourceNotFoundException", f"Function not found: {arn}"), (
        f"the refused stack's function must not exist; GetFunction answered {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
