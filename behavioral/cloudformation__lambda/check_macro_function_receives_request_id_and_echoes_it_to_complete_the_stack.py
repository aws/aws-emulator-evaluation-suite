"""macro-function-receives-request-id-and-echoes-it-to-complete-the-stack."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "macro-function-receives-request-id-and-echoes-it-to-complete-the-stack"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

_TAGS = [{"Key": "sim2real", "Value": CHECK}]
_HANDLE = "AWS::CloudFormation::WaitConditionHandle"
_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")

# Returns the event's own requestId and writes the invocation fields it saw into Metadata.
_MACRO_SRC = (
    "def handler(event, context):\n"
    "    seen = {k: event.get(k) for k in\n"
    "            ('requestId', 'accountId', 'region', 'transformId', 'params',\n"
    "             'templateParameterValues')}\n"
    "    piece = {'Type': event['params']['Becomes'], 'Metadata': {'Seen': seen}}\n"
    "    return {'requestId': event['requestId'], 'status': 'success', 'fragment': piece}\n"
)


def _registration(fn_name: str, macro_name: str) -> str:
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "ExecRole": {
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
            "Expander": {
                "Type": "AWS::Lambda::Function",
                "Properties": {
                    "FunctionName": fn_name, "Runtime": "python3.13", "Handler": "index.handler",
                    "Role": {"Fn::GetAtt": ["ExecRole", "Arn"]}, "Code": {"ZipFile": _MACRO_SRC},
                    "MemorySize": 128, "Timeout": 10, "Tags": _TAGS,
                },
            },
            "Registered": {
                "Type": "AWS::CloudFormation::Macro",
                "Properties": {"Name": macro_name,
                               "FunctionName": {"Fn::GetAtt": ["Expander", "Arn"]}},
            },
        },
    })


def _user_template(macro_name: str) -> str:
    def snippet(which: str) -> dict:
        return {"Fn::Transform": {"Name": macro_name,
                                  "Parameters": {"Becomes": _HANDLE, "Which": which}}}

    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Parameters": {"RunToken": {"Type": "String"}},
        "Resources": {"First": snippet("first"), "Second": snippet("second")},
    })


def _wait_stack(ctx, cfn, stack_id: str) -> dict:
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


def _delete_stack(ctx, cfn, box: dict) -> None:
    """Delete the stack and wait for DELETE_COMPLETE; any other end raises."""
    stack_id = box.get("id")
    if not stack_id:
        return
    if cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"] == "DELETE_COMPLETE":
        return
    cfn.delete_stack(StackName=stack_id)
    end = _wait_stack(ctx, cfn, stack_id)
    if end["StackStatus"] != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {end['StackStatus']!r}")


def _refused(fn) -> tuple:
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {got!r}")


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
    """Each macro invocation carries a requestId the function returns unchanged, with this account,
    Region, transformId, its parameters and the template's parameter values; the stack completes.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/macros-example.html
    """
    cfn = ctx.client("cloudformation")
    macro_name = ctx.unique_name("sim2real-xsvc-ridmacro-").replace("-", "")
    run_token = ctx.unique_name("tok-")
    reg_box: dict = {}
    use_box: dict = {}

    ctx.on_cleanup(lambda: _delete_stack(ctx, cfn, reg_box))
    reg_box["id"] = cfn.create_stack(
        StackName=ctx.unique_name("sim2real-xsvc-ridreg-"),
        TemplateBody=_registration(ctx.unique_name("sim2real-xsvc-ridfn-"), macro_name),
        Capabilities=["CAPABILITY_IAM"], Tags=_TAGS,
    )["StackId"]
    reg = _wait_stack(ctx, cfn, reg_box["id"])
    assert reg["StackStatus"] == "CREATE_COMPLETE", f"macro stack ended {reg['StackStatus']!r}"

    use_name = ctx.unique_name("sim2real-xsvc-riduse-")
    ctx.on_cleanup(lambda: _delete_stack(ctx, cfn, use_box))
    use_box["id"] = cfn.create_stack(
        StackName=use_name, TemplateBody=_user_template(macro_name),
        Parameters=[{"ParameterKey": "RunToken", "ParameterValue": run_token}],
        Capabilities=["CAPABILITY_AUTO_EXPAND"], Tags=_TAGS,
    )["StackId"]
    used = _wait_stack(ctx, cfn, use_box["id"])
    assert used["StackStatus"] == "CREATE_COMPLETE", f"consumer stack ended {used['StackStatus']!r}"

    raw = cfn.get_template(StackName=use_box["id"], TemplateStage="Processed")["TemplateBody"]
    processed = json.loads(raw) if isinstance(raw, str) else json.loads(json.dumps(raw))
    request_ids = []
    for logical, which in (("First", "first"), ("Second", "second")):
        resource = processed["Resources"][logical]
        assert resource["Type"] == _HANDLE, f"processed {logical} has Type {resource.get('Type')!r}"
        seen = resource["Metadata"]["Seen"]
        rid = seen["requestId"]
        assert isinstance(rid, str) and _UUID.match(rid), (
            f"{logical}'s invocation carried requestId of shape {type(rid).__name__} "
            f"length {len(rid) if isinstance(rid, str) else 'n/a'}, expected a lowercase UUID"
        )
        request_ids.append(rid)
        assert seen["accountId"] == ctx.account, f"{logical}'s invocation named another account"
        assert seen["region"] == ctx.region, f"{logical}'s invocation named Region {seen['region']!r}"
        assert seen["transformId"] == f"{ctx.account}::{macro_name}", (
            f"{logical}'s transformId does not join this account and the macro name"
        )
        assert seen["params"] == {"Becomes": _HANDLE, "Which": which}, (
            f"{logical}'s invocation carried params {seen['params']!r}"
        )
        assert seen["templateParameterValues"] == {"RunToken": run_token}, (
            f"{logical}'s invocation carried template parameters {seen['templateParameterValues']!r}"
        )
    assert request_ids[0] != request_ids[1], "the two snippet invocations shared one requestId"

    for logical in ("First", "Second"):
        detail = cfn.describe_stack_resource(StackName=use_box["id"], LogicalResourceId=logical)[
            "StackResourceDetail"
        ]
        assert (detail["ResourceType"], detail["ResourceStatus"]) == (_HANDLE, "CREATE_COMPLETE"), (
            f"deployed {logical} is {detail['ResourceType']!r} in {detail['ResourceStatus']!r}"
        )

    cfn.delete_stack(StackName=use_box["id"])
    gone = _wait_stack(ctx, cfn, use_box["id"])
    assert gone["StackStatus"] == "DELETE_COMPLETE", f"consumer delete ended {gone['StackStatus']!r}"
    got = _refused(lambda: cfn.describe_stack_resource(StackName=use_name, LogicalResourceId="First"))
    want = ("ValidationError", f"Stack '{use_name}' does not exist")
    assert got == want, f"after the delete DescribeStackResource answered {got!r}, expected {want!r}"
    cfn.delete_stack(StackName=reg_box["id"])
    gone = _wait_stack(ctx, cfn, reg_box["id"])
    assert gone["StackStatus"] == "DELETE_COMPLETE", f"macro stack delete ended {gone['StackStatus']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
