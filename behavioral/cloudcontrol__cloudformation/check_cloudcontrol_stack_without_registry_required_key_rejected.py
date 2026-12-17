"""cloudcontrol-stack-without-registry-required-key-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cloudcontrol-stack-without-registry-required-key-rejected"
GROUP = "cross-service"
SERVICES = ["cloudcontrol", "cloudformation"]

_TYPE = "AWS::CloudFormation::Stack"
_TEMPLATE = json.dumps({
    "AWSTemplateFormatVersion": "2010-09-09",
    "Resources": {"Beacon": {"Type": "AWS::CloudFormation::WaitConditionHandle"}},
})


def _refusal(call) -> tuple:
    """(code, message) of the ClientError call() raises; an answer instead raises."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused, it answered {answer!r}")


def _finish(cc, token: str, budget_s: float = 300.0) -> dict:
    """The resource request's progress event once it is no longer pending or in progress."""
    limit = time.monotonic() + budget_s
    while True:
        event = cc.get_resource_request_status(RequestToken=token)["ProgressEvent"]
        if event["OperationStatus"] not in ("PENDING", "IN_PROGRESS"):
            return event
        if time.monotonic() > limit:
            raise AssertionError(f"resource request stayed {event['OperationStatus']!r} for {budget_s}s")
        time.sleep(2)


def _stacks_marked(cfn, marker: str) -> list:
    """Names of live stacks carrying the tag value ``marker``, across every page."""
    names = []
    for page in cfn.get_paginator("describe_stacks").paginate():
        names += [s["StackName"] for s in page["Stacks"]
                  if {"Key": "sim2real", "Value": marker} in s.get("Tags", [])]
    return names


def _drop(cc, cfn, name: str) -> None:
    """Delete the stack named ``name`` through Cloud Control if CloudFormation holds it live."""
    try:
        stack = cfn.describe_stacks(StackName=name)["Stacks"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ValidationError":
            return
        raise
    if stack["StackStatus"] == "DELETE_COMPLETE":
        return
    event = _finish(cc, cc.delete_resource(TypeName=_TYPE, Identifier=stack["StackId"])[
        "ProgressEvent"]["RequestToken"])
    if event["OperationStatus"] != "SUCCESS":
        raise AssertionError(f"stack delete ended {event!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Cloud Control refuses a stack whose desired state leaves out a key the CloudFormation registry
    schema lists as required, naming that key, and creates nothing; with the key present it creates it.
    """
    cc = ctx.client("cloudcontrol")
    cfn = ctx.client("cloudformation")
    name = ctx.unique_name("sim2real-xsvc-ccreq-")
    ctx.on_cleanup(lambda n=name: _drop(cc, cfn, n))

    schema = json.loads(cfn.describe_type(Type="RESOURCE", TypeName=_TYPE)["Schema"])
    required = schema.get("required")
    assert isinstance(required, list) and required, f"the registry schema lists required {required!r}"
    unknown = sorted(set(required) - set(schema["properties"]))
    assert not unknown, f"required keys {unknown!r} are not properties of the schema"
    assert "StackName" in required, f"the registry no longer requires StackName: {required!r}"

    full = {"StackName": name, "TemplateBody": _TEMPLATE, "Tags": [{"Key": "sim2real", "Value": name}]}
    for key in required:
        partial = {k: v for k, v in full.items() if k != key}
        got = _refusal(lambda s=partial: cc.create_resource(TypeName=_TYPE, DesiredState=json.dumps(s)))
        want = ("ValidationException", f"Model validation failed (#: required key [{key}] not found)")
        assert got == want, f"leaving out {key!r} should be refused as {want!r}, got {got!r}"
    assert _stacks_marked(cfn, name) == [], "a refused desired state left a stack behind"
    missing = _refusal(lambda: cfn.describe_stacks(StackName=name))
    assert missing == ("ValidationError", f"Stack with id {name} does not exist"), (
        f"CloudFormation should hold no stack named after the refused request, got {missing!r}")

    # Positive control: the same desired state with every required key creates the stack.
    made = _finish(cc, cc.create_resource(TypeName=_TYPE, DesiredState=json.dumps(full))[
        "ProgressEvent"]["RequestToken"])
    assert made["OperationStatus"] == "SUCCESS", f"the complete desired state should apply, got {made!r}"
    stack = cfn.describe_stacks(StackName=made["Identifier"])["Stacks"][0]
    seen = (stack["StackName"], stack["StackStatus"], stack.get("Tags"))
    assert seen == (name, "CREATE_COMPLETE", full["Tags"]), f"CloudFormation reads the created stack as {seen!r}"
    assert _stacks_marked(cfn, name) == [name], "the created stack is missing from DescribeStacks"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
