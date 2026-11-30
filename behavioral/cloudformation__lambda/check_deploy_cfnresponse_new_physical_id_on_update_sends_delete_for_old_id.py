"""deploy-cfnresponse-new-physical-id-on-update-sends-delete-for-old-id."""

from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfnresponse-new-physical-id-on-update-sends-delete-for-old-id"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

# Inline provider: the id it reports is derived from its properties, and each request it
# receives is recorded as a tag on its own function so the delivery is readable at Lambda.
_PROVIDER = """
import time
import boto3
import cfnresponse

def _record(arn, key, value):
    for attempt in range(5):
        try:
            boto3.client("lambda").tag_resource(Resource=arn, Tags={key: value})
            return
        except Exception:
            if attempt == 4:
                raise
            time.sleep(2)

def handler(event, context):
    kind = event["RequestType"]
    props = event["ResourceProperties"]
    if kind == "Delete":
        physical = event["PhysicalResourceId"]
    else:
        physical = "Waiter-" + props["Token"] + "-g" + props["Generation"]
    try:
        _record(context.invoked_function_arn,
                kind.lower() + "-" + physical.rsplit("-", 1)[-1], physical)
    finally:
        cfnresponse.send(event, context, cfnresponse.SUCCESS,
                         {"Seen": kind, "Prior": event.get("PhysicalResourceId", "none")},
                         physical)
"""


def _left(ctx, floor_s: float, cap_s: float) -> float:
    """A wait budget under the runner's remaining time, never below ``floor_s``."""
    remaining = ctx.time_left()
    if remaining is None:
        return cap_s
    return max(floor_s, min(cap_s, remaining - 60))


def _template(fn_name: str) -> str:
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Parameters": {"Token": {"Type": "String"}, "Generation": {"Type": "String"},
                       "Note": {"Type": "String"}},
        "Resources": {
            "ProviderRole": {"Type": "AWS::IAM::Role", "Properties": {
                "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [{
                    "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                    "Action": "sts:AssumeRole"}]},
                "Policies": [{"PolicyName": "record-requests", "PolicyDocument": {
                    "Version": "2012-10-17", "Statement": [{
                        "Effect": "Allow", "Action": "lambda:TagResource",
                        "Resource": {"Fn::Sub": "arn:${AWS::Partition}:lambda:${AWS::Region}:"
                                                "${AWS::AccountId}:function:" + fn_name}}]}}],
                "Tags": [{"Key": "sim2real", "Value": CHECK}]}},
            "Provider": {"Type": "AWS::Lambda::Function", "Properties": {
                "FunctionName": fn_name, "Runtime": "python3.13", "Handler": "index.handler",
                "Role": {"Fn::GetAtt": ["ProviderRole", "Arn"]}, "Timeout": 30, "Code": {"ZipFile": _PROVIDER},
                "Tags": [{"Key": "sim2real", "Value": CHECK}]}},
            "Waiter": {"Type": "Custom::Waiter", "Properties": {
                "ServiceToken": {"Fn::GetAtt": ["Provider", "Arn"]},
                "Token": {"Ref": "Token"}, "Generation": {"Ref": "Generation"},
                "Note": {"Ref": "Note"}}},
        },
        "Outputs": {
            "WaiterRef": {"Value": {"Ref": "Waiter"}},
            "Seen": {"Value": {"Fn::GetAtt": ["Waiter", "Seen"]}},
            "Prior": {"Value": {"Fn::GetAtt": ["Waiter", "Prior"]}},
        },
    })


def _params(token: str, generation: str, note: str) -> list[dict]:
    return [{"ParameterKey": "Token", "ParameterValue": token},
            {"ParameterKey": "Generation", "ParameterValue": generation},
            {"ParameterKey": "Note", "ParameterValue": note}]


def _terminal(cfn, stack: str, budget_s: float) -> dict:
    """The stack once its status stops ending in IN_PROGRESS."""
    deadline = time.monotonic() + budget_s
    while True:
        desc = cfn.describe_stacks(StackName=stack)["Stacks"][0]
        if not desc["StackStatus"].endswith("_IN_PROGRESS"):
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {desc['StackStatus']!r} after {budget_s:.0f}s")
        time.sleep(2)


def _delete_stack(cfn, stack: str, budget_s: float) -> None:
    """Delete the stack and wait until DescribeStacks no longer finds it."""
    try:
        cfn.delete_stack(StackName=stack)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ValidationError":
            raise
        return
    deadline = time.monotonic() + budget_s
    while time.monotonic() < deadline:
        try:
            status = cfn.describe_stacks(StackName=stack)["Stacks"][0]["StackStatus"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ValidationError":
                return
            raise
        if status == "DELETE_COMPLETE":
            return
        if status == "DELETE_FAILED":
            raise AssertionError(f"stack {stack!r} reached DELETE_FAILED")
        time.sleep(2)
    raise AssertionError(f"stack {stack!r} was not deleted within {budget_s:.0f}s")


def _outputs(desc: dict) -> dict:
    return {o["OutputKey"]: o["OutputValue"] for o in desc["Outputs"]}


def _events(cfn, stack: str, request_token: str) -> list[dict]:
    """The Waiter's stack events stamped with one request's ClientRequestToken."""
    found = []
    for page in cfn.get_paginator("describe_stack_events").paginate(StackName=stack):
        found += [e for e in page["StackEvents"]
                  if e.get("ClientRequestToken") == request_token
                  and e["LogicalResourceId"] == "Waiter"]
    return found


def _tags_until(lam, fn_arn: str, key: str, budget_s: float) -> dict:
    """The function's tags once ``key`` is among them."""
    deadline = time.monotonic() + budget_s
    while True:
        current = lam.list_tags(Resource=fn_arn)["Tags"]
        if key in current or time.monotonic() > deadline:
            return current
        time.sleep(2)


def _update(ctx, cfn, stack: str, body: str, params: list[dict]) -> tuple[str, dict]:
    request_token = "upd-" + uuid.uuid4().hex
    cfn.update_stack(StackName=stack, TemplateBody=body, Parameters=params,
                     Capabilities=["CAPABILITY_IAM"], ClientRequestToken=request_token)
    return request_token, _terminal(cfn, stack, _left(ctx, 60, 300))


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:data-plane",
    "concern:deploy",
    "concern:e2e",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A custom resource takes the physical id its function sends through cfnresponse; an update
    answered with the same id is in place, and one answered with a new id makes CloudFormation
    send the function a Delete for the old id.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-cloudformation-customresource.html
    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/cfn-lambda-function-code-cfnresponsemodule.html
    """
    cfn = ctx.client("cloudformation")
    lam = ctx.client("lambda")

    fn_name = ctx.unique_name("sim2real-xsvc-crp")[:64]
    token = uuid.uuid4().hex[:12]
    first, second = f"Waiter-{token}-g1", f"Waiter-{token}-g2"
    stack = ctx.unique_name("sim2real-xsvc-crp-stack")[:128]
    body = _template(fn_name)
    ctx.on_cleanup(lambda: _delete_stack(cfn, stack, _left(ctx, 30, 240)))
    cfn.create_stack(StackName=stack, TemplateBody=body, Parameters=_params(token, "1", "a"),
                     Capabilities=["CAPABILITY_IAM"], Tags=[{"Key": "sim2real", "Value": CHECK}])
    created = _terminal(cfn, stack, _left(ctx, 60, 300))
    assert created["StackStatus"] == "CREATE_COMPLETE", (
        f"stack reached {created['StackStatus']!r}, expected 'CREATE_COMPLETE'"
    )
    fn_arn = lam.get_function(FunctionName=fn_name)["Configuration"]["FunctionArn"]
    out = _outputs(created)
    assert (out["WaiterRef"], out["Seen"], out["Prior"]) == (first, "Create", "none"), (
        f"after create the custom resource reports {out!r}, expected Ref {first!r} from the "
        "cfnresponse answer to a Create with no prior id"
    )
    resource = cfn.describe_stack_resource(StackName=stack, LogicalResourceId="Waiter")
    assert resource["StackResourceDetail"]["PhysicalResourceId"] == first, (
        f"Waiter's physical id is {resource['StackResourceDetail']['PhysicalResourceId']!r}, "
        f"expected {first!r}"
    )

    same_token, same = _update(ctx, cfn, stack, body, _params(token, "1", "b"))
    assert same["StackStatus"] == "UPDATE_COMPLETE", (
        f"in-place update reached {same['StackStatus']!r}, expected 'UPDATE_COMPLETE'"
    )
    out = _outputs(same)
    assert (out["WaiterRef"], out["Seen"], out["Prior"]) == (first, "Update", first), (
        f"after an update answered with the same id the resource reports {out!r}, expected Ref "
        f"{first!r}, an Update request and the prior id {first!r}"
    )
    deletes = [e for e in _events(cfn, stack, same_token) if e["ResourceStatus"].startswith("DELETE")]
    assert deletes == [], (
        f"an update answered with the unchanged id produced {len(deletes)} delete event(s) for "
        "the custom resource, expected none"
    )

    new_token, replaced = _update(ctx, cfn, stack, body, _params(token, "2", "b"))
    assert replaced["StackStatus"] == "UPDATE_COMPLETE", (
        f"replacing update reached {replaced['StackStatus']!r}, expected 'UPDATE_COMPLETE'"
    )
    out = _outputs(replaced)
    assert (out["WaiterRef"], out["Seen"], out["Prior"]) == (second, "Update", first), (
        f"after an update answered with a new id the resource reports {out!r}, expected Ref "
        f"{second!r}, an Update request and the prior id {first!r}"
    )
    swept = sorted((e["ResourceStatus"], e["PhysicalResourceId"])
                   for e in _events(cfn, stack, new_token)
                   if e["ResourceStatus"] == "DELETE_COMPLETE")
    assert swept == [("DELETE_COMPLETE", first)], (
        f"the replacing update's delete events for the custom resource were {swept!r}, "
        f"expected one DELETE_COMPLETE of the old id {first!r}"
    )
    recorded = _tags_until(lam, fn_arn, "delete-g1", _left(ctx, 20, 60))
    # only the request records: the stack also stamps its own aws: tags and the sim2real tag
    seen = {k: v for k, v in recorded.items() if k.split("-")[0] in ("create", "update", "delete")}
    assert seen == {"create-g1": first, "update-g1": first, "update-g2": second,
                    "delete-g1": first}, (
        f"the provider function recorded requests {seen!r}, expected a Create and an Update "
        f"answered {first!r}, an Update answered {second!r} and a Delete for {first!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
