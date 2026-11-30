"""deploy-custom-resource-service-token-change-on-update-rejected."""

from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-custom-resource-service-token-change-on-update-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "lambda"]

# Each provider stamps every request it serves onto its own function as a tag, so which
# function CloudFormation invoked is readable afterwards through Lambda.
_HANDLER = """
import os
import time
import boto3
import cfnresponse

def _stamp(arn, key, value):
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
    who = os.environ["PROVIDER_LABEL"]
    physical = event.get("PhysicalResourceId") or ("Gate-" + event["ResourceProperties"]["Token"])
    try:
        _stamp(context.invoked_function_arn, "served-" + kind.lower(),
               event["ResourceProperties"].get("Note", "none"))
    finally:
        cfnresponse.send(event, context, cfnresponse.SUCCESS,
                         {"Served": who, "Seen": kind}, physical)
"""


def _left(ctx, floor_s: float, cap_s: float) -> float:
    """A wait budget under the runner's remaining time, never below ``floor_s``."""
    remaining = ctx.time_left()
    if remaining is None:
        return cap_s
    return max(floor_s, min(cap_s, remaining - 60))


def _provider(label: str, fn_name: str) -> dict:
    return {"Type": "AWS::Lambda::Function", "Properties": {
        "FunctionName": fn_name, "Runtime": "python3.13", "Handler": "index.handler",
        "Role": {"Fn::GetAtt": ["ProviderRole", "Arn"]}, "Timeout": 30,
        "Environment": {"Variables": {"PROVIDER_LABEL": label}},
        "Code": {"ZipFile": _HANDLER}, "Tags": [{"Key": "sim2real", "Value": CHECK}]}}


def _template(prefix: str) -> str:
    """Two providers, one custom resource whose ServiceToken a parameter picks, and a fixed one
    the second provider serves so that provider's stamps are shown to be recorded."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Parameters": {"Token": {"Type": "String"}, "Note": {"Type": "String"},
                       "Pick": {"Type": "String", "AllowedValues": ["first", "second"]}},
        "Conditions": {"UseSecond": {"Fn::Equals": [{"Ref": "Pick"}, "second"]}},
        "Resources": {
            "ProviderRole": {"Type": "AWS::IAM::Role", "Properties": {
                "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [{
                    "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                    "Action": "sts:AssumeRole"}]},
                "Policies": [{"PolicyName": "stamp-requests", "PolicyDocument": {
                    "Version": "2012-10-17", "Statement": [{
                        "Effect": "Allow", "Action": "lambda:TagResource",
                        "Resource": {"Fn::Sub": "arn:${AWS::Partition}:lambda:${AWS::Region}:"
                                                "${AWS::AccountId}:function:" + prefix + "-*"}}]}}],
                "Tags": [{"Key": "sim2real", "Value": CHECK}]}},
            "FirstProvider": _provider("first", prefix + "-a"),
            "SecondProvider": _provider("second", prefix + "-b"),
            "Gate": {"Type": "Custom::Gate", "Properties": {
                "ServiceToken": {"Fn::If": ["UseSecond",
                                            {"Fn::GetAtt": ["SecondProvider", "Arn"]},
                                            {"Fn::GetAtt": ["FirstProvider", "Arn"]}]},
                "Token": {"Ref": "Token"}, "Note": {"Ref": "Note"}}},
            "Probe": {"Type": "Custom::Gate", "Properties": {
                "ServiceToken": {"Fn::GetAtt": ["SecondProvider", "Arn"]},
                "Token": "probe", "Note": "probe"}},
        },
        "Outputs": {
            "GateRef": {"Value": {"Ref": "Gate"}},
            "Served": {"Value": {"Fn::GetAtt": ["Gate", "Served"]}},
            "Seen": {"Value": {"Fn::GetAtt": ["Gate", "Seen"]}},
        },
    })


def _params(token: str, note: str, pick: str) -> list[dict]:
    return [{"ParameterKey": "Token", "ParameterValue": token},
            {"ParameterKey": "Note", "ParameterValue": note},
            {"ParameterKey": "Pick", "ParameterValue": pick}]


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


def _remove_stack(cfn, stack: str, budget_s: float) -> None:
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


def _stamps(lam, fn_arn: str) -> dict:
    """The request stamps a provider left on its own function."""
    return {k: v for k, v in lam.list_tags(Resource=fn_arn)["Tags"].items()
            if k.startswith("served-")}


def _stamps_until(ctx, lam, fn_arn: str, key: str) -> dict:
    """A provider's stamps once ``key`` is among them; raise if it never appears."""
    budget_s = _left(ctx, 20, 60)
    deadline = time.monotonic() + budget_s
    while True:
        found = _stamps(lam, fn_arn)
        if key in found:
            return found
        if time.monotonic() > deadline:
            raise AssertionError(f"no {key!r} stamp after {budget_s:.0f}s; stamps {found!r}")
        time.sleep(2)


def _update_events(cfn, stack: str, request_token: str) -> list[tuple[str, str]]:
    """(logical id, status) of every event one update produced, oldest first."""
    found = []
    for page in cfn.get_paginator("describe_stack_events").paginate(StackName=stack):
        found += [(e["LogicalResourceId"], e["ResourceStatus"]) for e in page["StackEvents"]
                  if e.get("ClientRequestToken") == request_token]
    return list(reversed(found))


def _update(ctx, cfn, stack: str, body: str, params: list[dict]) -> tuple[str, dict]:
    request_token = "upd-" + uuid.uuid4().hex
    cfn.update_stack(StackName=stack, TemplateBody=body, Parameters=params,
                     Capabilities=["CAPABILITY_IAM"], ClientRequestToken=request_token)
    return request_token, _terminal(cfn, stack, _left(ctx, 60, 300))


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:deploy",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """CloudFormation refuses an update pointing a custom resource at another provider function:
    it rolls back, the new provider is never sent the resource's request and the resource keeps
    its id and data, while the same update keeping the token succeeds through the original one.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-cloudformation-customresource.html
    """
    cfn = ctx.client("cloudformation")
    lam = ctx.client("lambda")

    prefix = ctx.unique_name("sim2real-xsvc-crt")[:60]
    token = uuid.uuid4().hex[:12]
    physical = f"Gate-{token}"
    stack = ctx.unique_name("sim2real-xsvc-crt-stack")[:128]
    body = _template(prefix)

    ctx.on_cleanup(lambda: _remove_stack(cfn, stack, _left(ctx, 30, 240)))
    cfn.create_stack(StackName=stack, TemplateBody=body, Parameters=_params(token, "a", "first"),
                     Capabilities=["CAPABILITY_IAM"], Tags=[{"Key": "sim2real", "Value": CHECK}])
    created = _terminal(cfn, stack, _left(ctx, 60, 300))
    assert created["StackStatus"] == "CREATE_COMPLETE", (
        f"stack reached {created['StackStatus']!r}, expected 'CREATE_COMPLETE'"
    )
    first_arn = lam.get_function(FunctionName=prefix + "-a")["Configuration"]["FunctionArn"]
    second_arn = lam.get_function(FunctionName=prefix + "-b")["Configuration"]["FunctionArn"]
    probed = _stamps_until(ctx, lam, second_arn, "served-create")
    assert probed == {"served-create": "probe"}, (
        f"the second provider recorded {probed!r} after create, expected only the fixed "
        "resource's Create with note 'probe'"
    )
    before = _outputs(created)
    assert before == {"GateRef": physical, "Served": "first", "Seen": "Create"}, (
        f"after create the custom resource reports {before!r}, expected the first provider's "
        f"Create answer with id {physical!r}"
    )

    moved_token, moved = _update(ctx, cfn, stack, body, _params(token, "b", "second"))
    assert moved["StackStatus"] == "UPDATE_ROLLBACK_COMPLETE", (
        f"an update changing the ServiceToken reached {moved['StackStatus']!r}, expected "
        "'UPDATE_ROLLBACK_COMPLETE'"
    )
    events = _update_events(cfn, stack, moved_token)
    statuses = [status for logical, status in events if logical == "Gate"]
    assert "UPDATE_FAILED" in statuses and "UPDATE_COMPLETE" not in statuses[:statuses.index(
        "UPDATE_FAILED")], (
        f"the custom resource's statuses during the ServiceToken update were {statuses!r}, "
        "expected an UPDATE_FAILED before any UPDATE_COMPLETE"
    )
    failed = sorted({logical for logical, status in events if status.endswith("_FAILED")})
    assert failed == ["Gate"], (
        f"the resources that failed during the ServiceToken update were {failed!r}, expected "
        "only the custom resource whose token changed, ['Gate']"
    )
    assert _outputs(moved) == before, (
        f"after the refused update the custom resource reports {_outputs(moved)!r}, expected "
        f"its data unchanged {before!r}"
    )
    detail = cfn.describe_stack_resource(StackName=stack, LogicalResourceId="Gate")
    assert detail["StackResourceDetail"]["PhysicalResourceId"] == physical, (
        f"Gate's physical id is {detail['StackResourceDetail']['PhysicalResourceId']!r} after "
        f"the refused update, expected {physical!r}"
    )
    named = _stamps(lam, second_arn)
    assert named == {"served-create": "probe"}, (
        f"the provider the refused update named recorded {named!r}, expected only the fixed "
        "resource's Create {'served-create': 'probe'}"
    )

    _, kept = _update(ctx, cfn, stack, body, _params(token, "b", "first"))
    assert kept["StackStatus"] == "UPDATE_COMPLETE", (
        f"the same update keeping the ServiceToken reached {kept['StackStatus']!r}, expected "
        "'UPDATE_COMPLETE'"
    )
    after = _outputs(kept)
    assert after == {"GateRef": physical, "Served": "first", "Seen": "Update"}, (
        f"after the update keeping the token the resource reports {after!r}, expected the first "
        f"provider's Update answer with id {physical!r}"
    )
    first = _stamps_until(ctx, lam, first_arn, "served-update")
    assert first == {"served-create": "a", "served-update": "b"}, (
        f"the original provider recorded {first!r}, expected its Create with note 'a' and the "
        "Update with note 'b'"
    )
    later = _stamps(lam, second_arn)
    assert later == {"served-create": "probe"}, (
        f"the second provider recorded {later!r}, expected only the fixed resource's Create"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
