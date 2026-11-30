"""deploy-cfn-lambda-alias-gets-no-stack-tags-and-tagging-it-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-lambda-alias-gets-no-stack-tags-and-tagging-it-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

_STACK_WAIT_S = 420.0
_STACK_TAG = ("sim2real-stack-level", "from-the-stack")
_EXTRA_TAG = ("tier", "gold")
_NO_ALIAS_TAGS = "Tags on function aliases and versions are not supported. Please specify a function ARN."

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


def _tag_map(lam, arn: str) -> dict:
    return lam.list_tags(Resource=arn)["Tags"]


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Stack tags reach the AWS::Lambda::Function a stack creates but its AWS::Lambda::Alias carries
    none: Lambda refuses to list or add tags on the alias ARN, and the function's tags stay unchanged.
    """
    cfn = ctx.client("cloudformation")
    lam = ctx.client("lambda")

    fn = ctx.unique_name("sim2real-xsvc-aliastag-")
    stack = ctx.unique_name("sim2real-xsvc-aliastag-stk-")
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
            "Pinned": {"Type": "AWS::Lambda::Version", "Properties": {"FunctionName": {"Ref": "Fn"}}},
            "Stable": {
                "Type": "AWS::Lambda::Alias",
                "Properties": {"FunctionName": {"Ref": "Fn"}, "Name": "stable",
                               "FunctionVersion": {"Fn::GetAtt": ["Pinned", "Version"]}},
            },
        },
        "Outputs": {"AliasArn": {"Value": {"Ref": "Stable"}}},
    }

    stack_id = cfn.create_stack(
        StackName=stack, TemplateBody=json.dumps(template), Capabilities=["CAPABILITY_IAM"],
        Tags=[{"Key": "sim2real", "Value": CHECK}, {"Key": _STACK_TAG[0], "Value": _STACK_TAG[1]}],
    )["StackId"]
    ctx.on_cleanup(lambda: _remove_stack(ctx, cfn, stack_id))
    created = _await_stack(ctx, cfn, stack_id)
    assert created["StackStatus"] == "CREATE_COMPLETE", (
        f"stack ended {created['StackStatus']!r}; failed resources {_failed_events(cfn, stack_id)!r}")
    alias_arn = {o["OutputKey"]: o["OutputValue"] for o in created["Outputs"]}["AliasArn"]
    fn_arn = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn}"
    assert alias_arn == f"{fn_arn}:stable", f"Ref of the alias is not {fn}'s ARN qualified by 'stable'"

    fn_tags = _tag_map(lam, fn_arn)
    assert fn_tags.get(_STACK_TAG[0]) == _STACK_TAG[1], (
        f"the stack-level tag must reach the function, its tags are {sorted(fn_tags)!r}")
    assert fn_tags.get("aws:cloudformation:logical-id") == "Fn", (
        f"aws:cloudformation:logical-id on the function is {fn_tags.get('aws:cloudformation:logical-id')!r}")
    assert fn_tags.get("aws:cloudformation:stack-id") == stack_id, (
        "aws:cloudformation:stack-id on the function does not name the stack that created it")

    listed = _refusal(lambda: lam.list_tags(Resource=alias_arn))
    assert listed == ("InvalidParameterValueException", _NO_ALIAS_TAGS), (
        f"ListTags on the alias ARN answered {listed!r}")

    added = _refusal(lambda: lam.tag_resource(Resource=alias_arn, Tags=dict([_EXTRA_TAG])))
    assert added == ("InvalidParameterValueException", _NO_ALIAS_TAGS), (
        f"TagResource on the alias ARN answered {added!r}")
    unchanged = _tag_map(lam, fn_arn)
    assert unchanged == fn_tags, (
        f"a refused alias tag must not land on the function: tags went from {sorted(fn_tags)!r} "
        f"to {sorted(unchanged)!r}")

    lam.tag_resource(Resource=fn_arn, Tags=dict([_EXTRA_TAG]))
    tagged = _tag_map(lam, fn_arn)
    assert tagged == {**fn_tags, _EXTRA_TAG[0]: _EXTRA_TAG[1]}, (
        f"the same tag on the function ARN must apply, its tags are now {sorted(tagged.items())!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
