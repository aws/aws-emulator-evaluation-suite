"""deploy-custom-resource-getatt-id-without-response-data-id-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-custom-resource-getatt-id-without-response-data-id-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

_TAGS = [{"Key": "sim2real", "Value": CHECK}]
_STACK_CAP_S = 600.0
_SETTLED = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED",
})
# The value the template declares under Id, and the one the handler may return as Data.Id.
_TEMPLATE_ID = "declared-by-the-template"
_DATA_ID = "returned-by-the-provider"

# Reports which properties arrived and returns Data.Id only when ReturnId is non-empty.
# cfnresponse is the response module CloudFormation provides to inline (ZipFile) Python code.
_PROVIDER = r"""
import cfnresponse


def handler(event, context):
    props = event.get("ResourceProperties", {})
    data = {"IdSeen": props.get("Id", "(none)"), "Names": ",".join(sorted(props))}
    if props.get("ReturnId"):
        data["Id"] = props["ReturnId"]
    physical = event.get("PhysicalResourceId") or props["Physical"]
    cfnresponse.send(event, context, cfnresponse.SUCCESS, data, physical)
"""


def _template(physical: str, return_id: str, read_id: bool) -> str:
    """A role, an inline Python provider and one CustomResource whose template sets Id; *read_id*
    adds the output that reads Fn::GetAtt Id."""
    outputs = {
        "WidgetRef": {"Value": {"Ref": "Widget"}},
        "IdSeen": {"Value": {"Fn::GetAtt": ["Widget", "IdSeen"]}},
        "Names": {"Value": {"Fn::GetAtt": ["Widget", "Names"]}},
    }
    if read_id:
        outputs["WidgetId"] = {"Value": {"Fn::GetAtt": ["Widget", "Id"]}}
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "ProviderRole": {"Type": "AWS::IAM::Role", "Properties": {
                "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [{
                    "Effect": "Allow",
                    "Principal": {"Service": "lambda.amazonaws.com"},
                    "Action": "sts:AssumeRole",
                }]},
                "Tags": _TAGS,
            }},
            "Provider": {"Type": "AWS::Lambda::Function", "Properties": {
                "Runtime": "python3.13",
                "Handler": "index.handler",
                "Timeout": 30,
                "Role": {"Fn::GetAtt": ["ProviderRole", "Arn"]},
                "Code": {"ZipFile": _PROVIDER},
                "Tags": _TAGS,
            }},
            "Widget": {"Type": "AWS::CloudFormation::CustomResource", "Properties": {
                "ServiceToken": {"Fn::GetAtt": ["Provider", "Arn"]},
                "ServiceTimeout": "60",
                "Id": _TEMPLATE_ID,
                "Physical": physical,
                "ReturnId": return_id,
            }},
        },
        "Outputs": outputs,
    })


def _budget_s(ctx, cap_s: float) -> float:
    """cap_s, bounded by the runner's remaining time less 5 s; a teardown passes ctx=None."""
    left = None if ctx is None else ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _settle(ctx, cfn, stack_id: str, terminal=_SETTLED) -> dict:
    """Poll DescribeStacks by StackId until the stack reaches a status in *terminal*."""
    timeout = _budget_s(ctx, _STACK_CAP_S)
    deadline = time.monotonic() + timeout
    while True:
        stack = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]
        if stack["StackStatus"] in terminal:
            return stack
        if time.monotonic() >= deadline:
            raise AssertionError(f"stack still {stack['StackStatus']!r} after {timeout:.0f}s")
        time.sleep(2)


def _delete_stack(cfn, stack_id: str) -> None:
    """Delete by StackId and wait for DELETE_COMPLETE; any other end raises."""
    stack = _settle(None, cfn, stack_id)
    if stack["StackStatus"] == "DELETE_COMPLETE":
        return
    cfn.delete_stack(StackName=stack_id)
    stack = _settle(None, cfn, stack_id, frozenset({"DELETE_COMPLETE", "DELETE_FAILED"}))
    if stack["StackStatus"] != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {stack['StackStatus']!r}")


def _launch(ctx, cfn, return_id: str, read_id: bool) -> tuple[str, str]:
    """CreateStack of one provider stack; its delete is registered before the create returns."""
    name = ctx.unique_name("sim2real-xsvc-crid-")
    stack_id = cfn.create_stack(
        StackName=name,
        TemplateBody=_template(f"{name}-widget", return_id, read_id),
        Capabilities=["CAPABILITY_IAM"],
        Tags=_TAGS,
    )["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _delete_stack(cfn, sid))
    shape = (rf"^arn:aws[a-z-]*:cloudformation:{re.escape(ctx.region)}:{ctx.account}:"
             rf"stack/{re.escape(name)}/[0-9a-f]{{8}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-"
             rf"[0-9a-f]{{4}}-[0-9a-f]{{12}}$")
    assert re.fullmatch(shape, stack_id), f"StackId {stack_id!r} does not match {shape!r}"
    return name, stack_id


def _events(cfn, stack_id: str) -> list[dict]:
    """Every stack event, oldest first."""
    rows: list[dict] = []
    for page in cfn.get_paginator("describe_stack_events").paginate(StackName=stack_id):
        rows.extend(page["StackEvents"])
    return rows[::-1]


def _settled_rows(events: list[dict], logical_id: str) -> list[str]:
    """The non-IN_PROGRESS statuses of *logical_id*, oldest first."""
    return [e["ResourceStatus"] for e in events if e["LogicalResourceId"] == logical_id
            and not e["ResourceStatus"].endswith("_IN_PROGRESS")]


def _not_found(fn) -> tuple[str, str]:
    """(code, message) of the ClientError fn() raises; a success is a failure."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the read to be refused, it answered {result!r}")


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A CustomResource's template Id reaches its Lambda provider like any property, and Fn::GetAtt
    Id resolves only from the response's Data.Id: without it the stack rolls back, though the same
    stack deploys when the provider returns Data.Id or when the template does not read Id.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-cloudformation-customresource.html
    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/crpg-ref-responses.html
    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/cfn-lambda-function-code-cfnresponsemodule.html
    """
    cfn = ctx.client("cloudformation")
    lam = ctx.client("lambda")

    # The control and the rolled-back stack differ only in whether the provider returns Data.Id;
    # the rolled-back stack and the twin differ only in whether the template reads Fn::GetAtt Id.
    good_name, good_id = _launch(ctx, cfn, _DATA_ID, True)
    bad_name, bad_id = _launch(ctx, cfn, "", True)
    twin_name, twin_id = _launch(ctx, cfn, "", False)

    good = _settle(ctx, cfn, good_id)
    assert good["StackStatus"] == "CREATE_COMPLETE", (
        f"control stack ended {good['StackStatus']!r}: "
        f"{[(e['LogicalResourceId'], e['ResourceStatus']) for e in _events(cfn, good_id)]!r}"
    )
    outputs = {o["OutputKey"]: o["OutputValue"] for o in good.get("Outputs", [])}
    want = {
        "WidgetRef": f"{good_name}-widget",
        "WidgetId": _DATA_ID,
        "IdSeen": _TEMPLATE_ID,
        "Names": "Id,Physical,ReturnId,ServiceTimeout,ServiceToken",
    }
    assert outputs == want, f"control outputs {outputs!r}, expected {want!r}"
    widget = cfn.describe_stack_resource(StackName=good_id, LogicalResourceId="Widget")
    physical = widget["StackResourceDetail"]["PhysicalResourceId"]
    assert physical == f"{good_name}-widget", (
        f"the CustomResource's physical id is {physical!r}, not the provider's {good_name}-widget"
    )

    # The provider's function is a real Lambda function the stack created.
    fn_name = cfn.describe_stack_resource(
        StackName=good_id, LogicalResourceId="Provider")["StackResourceDetail"]["PhysicalResourceId"]
    assert re.fullmatch(r"^[A-Za-z0-9_-]{1,64}$", fn_name), f"function name {fn_name!r}"
    partition = good_id.split(":")[1]
    fn_arn = f"arn:{partition}:lambda:{ctx.region}:{ctx.account}:function:{fn_name}"
    config = lam.get_function(FunctionName=fn_name)["Configuration"]
    got = (config["FunctionArn"], config["Runtime"], config["Handler"])
    assert got == (fn_arn, "python3.13", "index.handler"), f"provider function reads {got!r}"

    bad = _settle(ctx, cfn, bad_id)
    events = _events(cfn, bad_id)
    assert bad["StackStatus"] == "ROLLBACK_COMPLETE", (
        f"stack whose provider returned no Data.Id ended {bad['StackStatus']!r}, expected "
        f"ROLLBACK_COMPLETE"
    )
    rows = _settled_rows(events, "Widget")
    assert rows == ["CREATE_COMPLETE", "DELETE_COMPLETE"], (
        f"the CustomResource itself must create and then roll back, its statuses were {rows!r}"
    )
    rollbacks = [e for e in events if e["LogicalResourceId"] == bad_name
                 and e["ResourceStatus"] == "ROLLBACK_IN_PROGRESS"]
    assert len(rollbacks) == 1, f"expected one ROLLBACK_IN_PROGRESS stack event, got {rollbacks!r}"
    assert "Outputs" not in bad or bad["Outputs"] == [], f"rolled-back outputs {bad['Outputs']!r}"

    # Without the Fn::GetAtt Id read, the same provider and its other Data values deploy.
    twin = _settle(ctx, cfn, twin_id)
    assert twin["StackStatus"] == "CREATE_COMPLETE", (
        f"stack that does not read Fn::GetAtt Id ended {twin['StackStatus']!r}: "
        f"{[(e['LogicalResourceId'], e['ResourceStatus']) for e in _events(cfn, twin_id)]!r}"
    )
    outputs = {o["OutputKey"]: o["OutputValue"] for o in twin.get("Outputs", [])}
    want = {
        "WidgetRef": f"{twin_name}-widget",
        "IdSeen": _TEMPLATE_ID,
        "Names": "Id,Physical,ReturnId,ServiceTimeout,ServiceToken",
    }
    assert outputs == want, f"twin outputs {outputs!r}, expected {want!r}"

    # Deleting the control stack removes the provider function it created.
    _delete_stack(cfn, good_id)
    got = _not_found(lambda: lam.get_function(FunctionName=fn_name))
    assert got == ("ResourceNotFoundException", f"Function not found: {fn_arn}"), (
        f"GetFunction after the stack delete answered {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
