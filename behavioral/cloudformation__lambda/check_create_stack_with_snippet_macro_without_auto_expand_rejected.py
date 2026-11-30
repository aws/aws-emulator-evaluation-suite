"""create-stack-with-snippet-macro-without-auto-expand-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-stack-with-snippet-macro-without-auto-expand-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

_TAGS = [{"Key": "sim2real", "Value": CHECK}]
_WCH = "AWS::CloudFormation::WaitConditionHandle"

# Returns a fixed resource body whatever the snippet held.
_MACRO_SRC = (
    "def handler(event, context):\n"
    "    body = {'Type': event['params']['ResourceType']}\n"
    "    return {'requestId': event['requestId'], 'status': 'success', 'fragment': body}\n"
)


def _macro_template(fn_name: str, macro_name: str) -> str:
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "FnRole": {
                "Type": "AWS::IAM::Role",
                "Properties": {
                    "AssumeRolePolicyDocument": {
                        "Version": "2012-10-17",
                        "Statement": [{"Effect": "Allow",
                                       "Principal": {"Service": "lambda.amazonaws.com"},
                                       "Action": "sts:AssumeRole"}],
                    },
                    "Tags": _TAGS,
                },
            },
            "Fn": {
                "Type": "AWS::Lambda::Function",
                "Properties": {
                    "FunctionName": fn_name, "Runtime": "python3.13", "Handler": "index.handler",
                    "Role": {"Fn::GetAtt": ["FnRole", "Arn"]}, "Code": {"ZipFile": _MACRO_SRC},
                    "MemorySize": 128, "Timeout": 10, "Tags": _TAGS,
                },
            },
            "Def": {
                "Type": "AWS::CloudFormation::Macro",
                "Properties": {"Name": macro_name, "FunctionName": {"Fn::GetAtt": ["Fn", "Arn"]}},
            },
        },
    })


def _with_snippet(macro_name: str) -> str:
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Expanded": {"Fn::Transform": {"Name": macro_name,
                                           "Parameters": {"ResourceType": _WCH}}},
        },
    })


_PLAIN = json.dumps({
    "AWSTemplateFormatVersion": "2010-09-09",
    "Resources": {"Expanded": {"Type": _WCH}},
})


def _quiet(ctx, cfn, stack_id: str) -> dict:
    """Poll the stack until no operation is in progress, within the check's remaining time."""
    left = ctx.time_left()
    budget = max(30.0, (left if left is not None else 600.0) - 30.0)
    until = time.monotonic() + budget
    while True:
        stack = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]
        if not stack["StackStatus"].endswith("_IN_PROGRESS"):
            return stack
        if time.monotonic() > until:
            raise AssertionError(f"stack still {stack['StackStatus']!r} after {budget:.0f}s")
        time.sleep(2)


def _gone(ctx, cfn, slot: dict) -> None:
    """Delete the stack and wait for DELETE_COMPLETE; any other end raises."""
    stack_id = slot.get("id")
    if not stack_id:
        return
    if cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"] == "DELETE_COMPLETE":
        return
    cfn.delete_stack(StackName=stack_id)
    end = _quiet(ctx, cfn, stack_id)
    if end["StackStatus"] != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {end['StackStatus']!r}")


def _code_and_message(fn) -> tuple:
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {got!r}")


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:deploy",
    "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """CreateStack refuses a template whose resource is an Fn::Transform snippet of a Lambda-backed
    macro unless CAPABILITY_AUTO_EXPAND is acknowledged; no stack is created until it is.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/template-macros-overview.html
    """
    cfn = ctx.client("cloudformation")
    macro_name = ctx.unique_name("sim2real-xsvc-aemacro-").replace("-", "")
    macro_slot: dict = {}
    plain_slot: dict = {}
    expanded_slot: dict = {}

    ctx.on_cleanup(lambda: _gone(ctx, cfn, macro_slot))
    macro_slot["id"] = cfn.create_stack(
        StackName=ctx.unique_name("sim2real-xsvc-aereg-"),
        TemplateBody=_macro_template(ctx.unique_name("sim2real-xsvc-aefn-"), macro_name),
        Capabilities=["CAPABILITY_IAM"], Tags=_TAGS,
    )["StackId"]
    reg = _quiet(ctx, cfn, macro_slot["id"])
    assert reg["StackStatus"] == "CREATE_COMPLETE", f"macro stack ended {reg['StackStatus']!r}"

    # Control: the same resource written without the transform needs no capability.
    ctx.on_cleanup(lambda: _gone(ctx, cfn, plain_slot))
    plain_slot["id"] = cfn.create_stack(
        StackName=ctx.unique_name("sim2real-xsvc-aeplain-"), TemplateBody=_PLAIN, Tags=_TAGS,
    )["StackId"]
    plain = _quiet(ctx, cfn, plain_slot["id"])
    assert plain["StackStatus"] == "CREATE_COMPLETE", f"plain stack ended {plain['StackStatus']!r}"

    refused_name = ctx.unique_name("sim2real-xsvc-aeuse-")
    got = _code_and_message(lambda: cfn.create_stack(
        StackName=refused_name, TemplateBody=_with_snippet(macro_name), Tags=_TAGS,
    ))
    want = ("InsufficientCapabilitiesException", "Requires capabilities : [CAPABILITY_AUTO_EXPAND]")
    assert got == want, f"CreateStack without the capability answered {got!r}, expected {want!r}"

    absent = _code_and_message(lambda: cfn.describe_stacks(StackName=refused_name))
    want_absent = ("ValidationError", f"Stack with id {refused_name} does not exist")
    assert absent == want_absent, f"after the refusal DescribeStacks answered {absent!r}"

    ctx.on_cleanup(lambda: _gone(ctx, cfn, expanded_slot))
    expanded_slot["id"] = cfn.create_stack(
        StackName=refused_name, TemplateBody=_with_snippet(macro_name),
        Capabilities=["CAPABILITY_AUTO_EXPAND"], Tags=_TAGS,
    )["StackId"]
    done = _quiet(ctx, cfn, expanded_slot["id"])
    assert done["StackStatus"] == "CREATE_COMPLETE", f"acknowledged stack ended {done['StackStatus']!r}"
    detail = cfn.describe_stack_resource(StackName=expanded_slot["id"], LogicalResourceId="Expanded")[
        "StackResourceDetail"
    ]
    assert detail["ResourceType"] == _WCH, f"the expanded resource is {detail['ResourceType']!r}"

    for slot in (expanded_slot, plain_slot, macro_slot):
        cfn.delete_stack(StackName=slot["id"])
        end = _quiet(ctx, cfn, slot["id"])
        assert end["StackStatus"] == "DELETE_COMPLETE", f"stack delete ended {end['StackStatus']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
