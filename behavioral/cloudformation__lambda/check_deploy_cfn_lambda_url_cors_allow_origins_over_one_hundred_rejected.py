"""deploy-cfn-lambda-url-cors-allow-origins-over-one-hundred-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-lambda-url-cors-allow-origins-over-one-hundred-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

_LIMIT = 100
_STACK_WAIT_S = 420.0

_HANDLER = "def handler(event, context):\n    return {'statusCode': 204}\n"


def _refusal(call):
    """(code, message) of the error ``call`` must raise; returning normally fails the check."""
    try:
        got = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _bounded(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - 10.0))


def _await_stack(ctx, cfn, stack_id: str) -> dict:
    """The stack once it leaves every *_IN_PROGRESS state."""
    limit = _bounded(ctx, _STACK_WAIT_S)
    deadline = time.monotonic() + limit
    while True:
        stack = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]
        if not stack["StackStatus"].endswith("_IN_PROGRESS"):
            return stack
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {stack['StackStatus']!r} after {limit:.0f}s")
        time.sleep(5)


def _failed_events(cfn, stack_id: str) -> list:
    out = []
    for page in cfn.get_paginator("describe_stack_events").paginate(StackName=stack_id):
        out += [(e["LogicalResourceId"], e["ResourceStatus"]) for e in page["StackEvents"]
                if e["ResourceStatus"].endswith("_FAILED")]
    return out


def _remove_stack(ctx, cfn, stack_id: str) -> None:
    """Delete the stack and wait until CloudFormation reports DELETE_COMPLETE."""
    if _await_stack(ctx, cfn, stack_id)["StackStatus"] == "DELETE_COMPLETE":
        return
    cfn.delete_stack(StackName=stack_id)
    final = _await_stack(ctx, cfn, stack_id)["StackStatus"]
    if final != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {final!r}: {_failed_events(cfn, stack_id)!r}")


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 5.0,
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


def _origins(label: str, count: int) -> list:
    return [f"https://{label}{i:03d}.example.com" for i in range(count)]


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An AWS::Lambda::Url deploys with exactly 100 AllowOrigins and Lambda reads all 100 back in order;
    an update carrying 101 is refused and changes nothing, while the same update cut to 100 applies.
    """
    cfn = ctx.client("cloudformation")
    lam = ctx.client("lambda")

    fn = ctx.unique_name("sim2real-xsvc-urlcors-")
    stack = ctx.unique_name("sim2real-xsvc-urlcors-stk-")
    deployed = _origins("app", _LIMIT)
    template = {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Role": {
                "Type": "AWS::IAM::Role",
                "Properties": {
                    "AssumeRolePolicyDocument": {
                        "Version": "2012-10-17",
                        "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                                       "Principal": {"Service": "lambda.amazonaws.com"}}],
                    },
                    "Tags": [{"Key": "sim2real", "Value": CHECK}],
                },
            },
            "Fn": {
                "Type": "AWS::Lambda::Function",
                "Properties": {
                    "FunctionName": fn,
                    "Runtime": "python3.13",
                    "Handler": "index.handler",
                    "Role": {"Fn::GetAtt": ["Role", "Arn"]},
                    "Code": {"ZipFile": _HANDLER},
                },
            },
            "FnUrl": {
                "Type": "AWS::Lambda::Url",
                "Properties": {
                    "TargetFunctionArn": {"Ref": "Fn"},
                    "AuthType": "AWS_IAM",
                    "Cors": {"AllowOrigins": deployed, "AllowMethods": ["GET"]},
                },
            },
        },
    }

    stack_id = cfn.create_stack(
        StackName=stack, TemplateBody=json.dumps(template), Capabilities=["CAPABILITY_IAM"],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["StackId"]
    ctx.on_cleanup(lambda: _remove_stack(ctx, cfn, stack_id))
    created = _await_stack(ctx, cfn, stack_id)
    assert created["StackStatus"] == "CREATE_COMPLETE", (
        f"a URL with {_LIMIT} origins must deploy, the stack ended {created['StackStatus']!r}; "
        f"failed resources {_failed_events(cfn, stack_id)!r}")

    read = lam.get_function_url_config(FunctionName=fn)["Cors"]["AllowOrigins"]
    assert read == deployed, (
        f"Lambda read back {len(read)} origins, expected the {_LIMIT} deployed in order; "
        f"first difference at {next((i for i, (a, b) in enumerate(zip(read, deployed)) if a != b), None)!r}")

    over = _origins("edge", _LIMIT + 1)
    got = _refusal(lambda: lam.update_function_url_config(
        FunctionName=fn, Cors={"AllowOrigins": over, "AllowMethods": ["GET"]}))
    want = ("ValidationException",
            f"1 validation error detected: Value '[{', '.join(over)}]' at 'cors.allowOrigins' "
            f"failed to satisfy constraint: Member must have length less than or equal to {_LIMIT}")
    assert got == want, f"an update with {_LIMIT + 1} origins answered {got!r}, expected {want!r}"

    after = lam.get_function_url_config(FunctionName=fn)["Cors"]["AllowOrigins"]
    assert after == deployed, (
        f"the refused update must leave the {_LIMIT} deployed origins, Lambda now holds "
        f"{len(after)} starting {after[:2]!r}")

    trimmed = over[:_LIMIT]
    lam.update_function_url_config(FunctionName=fn, Cors={"AllowOrigins": trimmed, "AllowMethods": ["GET"]})
    final = lam.get_function_url_config(FunctionName=fn)["Cors"]["AllowOrigins"]
    assert final == trimmed, (
        f"the same update cut to {_LIMIT} origins must apply, Lambda holds {len(final)} starting "
        f"{final[:2]!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
