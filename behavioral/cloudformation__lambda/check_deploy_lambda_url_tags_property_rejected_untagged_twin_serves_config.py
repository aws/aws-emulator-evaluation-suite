"""deploy-lambda-url-tags-property-rejected-untagged-twin-serves-config."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-lambda-url-tags-property-rejected-untagged-twin-serves-config"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

_LABEL = [{"Key": "sim2real", "Value": CHECK}]
_SOURCE = "def handler(event, context):\n    return {'statusCode': 200, 'body': 'url'}\n"


def _function_template(fn_name: str) -> str:
    return json.dumps({
        "Resources": {
            "ExecRole": {
                "Type": "AWS::IAM::Role",
                "Properties": {
                    "AssumeRolePolicyDocument": {
                        "Version": "2012-10-17",
                        "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                                       "Principal": {"Service": "lambda.amazonaws.com"}}],
                    },
                    "ManagedPolicyArns": [
                        "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
                    ],
                    "Tags": _LABEL,
                },
            },
            "Fn": {
                "Type": "AWS::Lambda::Function",
                "Properties": {
                    "FunctionName": fn_name, "Runtime": "python3.13", "Handler": "index.handler",
                    "Role": {"Fn::GetAtt": ["ExecRole", "Arn"]},
                    "Code": {"ZipFile": _SOURCE}, "Tags": _LABEL,
                },
            },
        },
        "Outputs": {"FnArn": {"Value": {"Fn::GetAtt": ["Fn", "Arn"]}}},
    })


def _url_template(fn_arn: str, *, with_tags: bool) -> str:
    props = {"TargetFunctionArn": fn_arn, "AuthType": "AWS_IAM"}
    if with_tags:
        props["Tags"] = _LABEL
    return json.dumps({
        "Resources": {"FnUrl": {"Type": "AWS::Lambda::Url", "Properties": props}},
        "Outputs": {"Address": {"Value": {"Fn::GetAtt": ["FnUrl", "FunctionUrl"]}}},
    })


def _settle(cf, stack_id: str, *, budget_s: float = 420.0) -> dict:
    """Poll the stack until no operation is in progress; return its description."""
    deadline = time.monotonic() + budget_s
    while True:
        stack = cf.describe_stacks(StackName=stack_id)["Stacks"][0]
        if not stack["StackStatus"].endswith("_IN_PROGRESS"):
            return stack
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {stack['StackStatus']!r} after {budget_s}s")
        time.sleep(3)


def _remove_stack(cf, stack_id: str) -> None:
    """Delete the stack by id and require DELETE_COMPLETE."""
    cf.delete_stack(StackName=stack_id)
    final = _settle(cf, stack_id)["StackStatus"]
    if final != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete finished as {final!r}")


def _events(cf, stack_id: str) -> list[dict]:
    return [ev for page in cf.get_paginator("describe_stack_events").paginate(StackName=stack_id)
            for ev in page["StackEvents"]]


def _launch(ctx, cf, body: str, *, iam: bool) -> tuple[str, dict]:
    """Create a stack, register its delete, and return it once it settles."""
    extra = {"Capabilities": ["CAPABILITY_IAM"]} if iam else {}
    stack_id = cf.create_stack(StackName=ctx.unique_name("sim2real-xsvc-urltag-"),
                               TemplateBody=body, Tags=_LABEL, **extra)["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _remove_stack(cf, sid))
    return stack_id, _settle(cf, stack_id)


def _function_stack(ctx, cf, fn_name: str, *, tries: int = 4) -> dict:
    """Deploy role and function; a rollback caused only by IAM propagation starts a fresh stack."""
    for attempt in range(tries):
        stack_id, stack = _launch(ctx, cf, _function_template(fn_name), iam=True)
        if stack["StackStatus"] == "CREATE_COMPLETE":
            return stack
        propagation = any(
            ev["LogicalResourceId"] == "Fn" and ev["ResourceStatus"] == "CREATE_FAILED"
            and "assumed" in (ev.get("ResourceStatusReason") or "")
            for ev in _events(cf, stack_id))
        if attempt + 1 == tries or not propagation:
            raise AssertionError(f"function stack ended {stack['StackStatus']!r}")
        _remove_stack(cf, stack_id)
        time.sleep(2 ** attempt * 5)
    raise AssertionError("unreachable")


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to fail but returned {got!r}")


def _reap_log_group(logs, name: str, *, quiet_reads: int = 3, budget_s: float = 150.0) -> None:
    """Delete ``name`` until it stays absent for ``quiet_reads`` reads; a late flush recreates it."""
    deadline = time.monotonic() + budget_s
    quiet = 0
    while quiet < quiet_reads:
        found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in found):
            quiet = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            quiet += 1
        if quiet < quiet_reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group kept reappearing for {budget_s}s")
            time.sleep(5)


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """AWS::Lambda::Url is not taggable: a Url declaring Tags fails to create and leaves the
    function without a URL, while the same Url without Tags creates one Lambda serves.

    Reference:
    https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-lambda-url.html
    """
    cf = ctx.client("cloudformation")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")

    fn_name = ctx.unique_name("sim2real-xsvc-urltag-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn_name}"))
    base = _function_stack(ctx, cf, fn_name)
    fn_arn = {o["OutputKey"]: o["OutputValue"] for o in base["Outputs"]}["FnArn"]

    tagged_id, tagged = _launch(ctx, cf, _url_template(fn_arn, with_tags=True), iam=False)
    assert tagged["StackStatus"] == "ROLLBACK_COMPLETE", (
        f"a Url declaring Tags left the stack {tagged['StackStatus']!r}, expected ROLLBACK_COMPLETE")
    history = _events(cf, tagged_id)
    failed = {ev["LogicalResourceId"] for ev in history if ev["ResourceStatus"] == "CREATE_FAILED"}
    assert failed == {tagged["StackName"]}, (
        f"logical ids that failed to create: {len(failed)}, the stack itself expected")
    url_states = sorted({ev["ResourceStatus"] for ev in history
                         if ev["LogicalResourceId"] == "FnUrl"})
    assert url_states == [], f"the Url should never be provisioned; its events: {url_states!r}"

    got = _refusal(lambda: lam.get_function_url_config(FunctionName=fn_name))
    assert got == ("ResourceNotFoundException", "The resource you requested does not exist."), (
        f"the function should have no URL after the refused create; GetFunctionUrlConfig gave {got!r}")

    plain_id, plain = _launch(ctx, cf, _url_template(fn_arn, with_tags=False), iam=False)
    assert plain["StackStatus"] == "CREATE_COMPLETE", (
        f"the untagged twin ended {plain['StackStatus']!r}, expected CREATE_COMPLETE")
    address = {o["OutputKey"]: o["OutputValue"] for o in plain["Outputs"]}["Address"]

    config = lam.get_function_url_config(FunctionName=fn_name)
    assert config["FunctionUrl"] == address, "GetAtt FunctionUrl differs from the URL Lambda reports"
    assert config["AuthType"] == "AWS_IAM", f"URL AuthType {config['AuthType']!r}, expected AWS_IAM"
    assert config["FunctionArn"] == fn_arn, "the URL targets a function other than the templated one"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
