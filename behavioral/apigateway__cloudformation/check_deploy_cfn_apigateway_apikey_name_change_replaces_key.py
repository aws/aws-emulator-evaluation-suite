"""deploy-cfn-apigateway-apikey-name-change-replaces-key."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-apigateway-apikey-name-change-replaces-key"
GROUP = "deploy"
SERVICES = ["apigateway", "cloudformation"]

_LOGICAL = "GatewayKey"


def _template(name: str, description: str) -> str:
    return json.dumps(
        {
            "AWSTemplateFormatVersion": "2010-09-09",
            "Resources": {
                _LOGICAL: {
                    "Type": "AWS::ApiGateway::ApiKey",
                    "Properties": {
                        "Name": name,
                        "Description": description,
                        "Enabled": True,
                        "Tags": [{"Key": "sim2real", "Value": CHECK}],
                    },
                }
            },
        }
    )


def _settle(cfn, stack: str) -> str:
    """The stack's status once it leaves every *_IN_PROGRESS state."""
    deadline = time.monotonic() + 360
    while time.monotonic() < deadline:
        status = cfn.describe_stacks(StackName=stack)["Stacks"][0]["StackStatus"]
        if not status.endswith("_IN_PROGRESS"):
            return status
        time.sleep(4)
    raise AssertionError(f"stack {stack} still {status!r} after the wait budget")


def _drop_stack(cfn, stack: str) -> None:
    """Delete the stack and wait until it is gone; a DELETE_FAILED raises."""
    cfn.delete_stack(StackName=stack)
    for _ in range(90):
        try:
            status = cfn.describe_stacks(StackName=stack)["Stacks"][0]["StackStatus"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ValidationError":
                return
            raise
        if status == "DELETE_COMPLETE":
            return
        if status == "DELETE_FAILED":
            raise AssertionError(f"stack {stack} reached DELETE_FAILED")
        time.sleep(4)
    raise AssertionError(f"stack {stack} not deleted within the wait budget")


def _key_id(cfn, stack: str) -> str:
    res = cfn.describe_stack_resource(StackName=stack, LogicalResourceId=_LOGICAL)
    return res["StackResourceDetail"]["PhysicalResourceId"]


def _preview(cfn, stack: str, body: str, label: str) -> dict:
    """Create an UPDATE change set and return the one change it plans for the key."""
    cfn.create_change_set(
        StackName=stack, ChangeSetName=label, TemplateBody=body, ChangeSetType="UPDATE"
    )
    deadline = time.monotonic() + 120
    while time.monotonic() < deadline:
        cs = cfn.describe_change_set(StackName=stack, ChangeSetName=label)
        if cs["Status"] in ("CREATE_COMPLETE", "FAILED"):
            break
        time.sleep(2)
    assert cs["Status"] == "CREATE_COMPLETE", (
        f"change set {label} ended {cs['Status']!r}: {cs.get('StatusReason')!r}"
    )
    changes = [c["ResourceChange"] for c in cs["Changes"]]
    assert [c["LogicalResourceId"] for c in changes] == [_LOGICAL], (
        f"change set {label} plans changes to {[c['LogicalResourceId'] for c in changes]!r}"
    )
    return changes[0]


def _apply(cfn, stack: str, label: str) -> None:
    cfn.execute_change_set(StackName=stack, ChangeSetName=label)
    status = _settle(cfn, stack)
    assert status == "UPDATE_COMPLETE", f"executing {label} left the stack {status!r}"


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it returned {result!r}")


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An ApiKey's Description updates in place, but a new Name is create-only: CloudFormation
    plans a replacement, mints a new key carrying the new name, and deletes the original key.
    """
    cfn = ctx.client("cloudformation")
    apigw = ctx.client("apigateway")
    stack = ctx.unique_name("sim2real-xsvc-keyname-")
    first_name = ctx.unique_name("sim2real-xsvc-kn-a-")
    second_name = ctx.unique_name("sim2real-xsvc-kn-b-")

    cfn.create_stack(
        StackName=stack,
        TemplateBody=_template(first_name, "first description"),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _drop_stack(cfn, stack))
    status = _settle(cfn, stack)
    assert status == "CREATE_COMPLETE", f"stack create ended {status!r}"
    original = _key_id(cfn, stack)
    assert apigw.get_api_key(apiKey=original)["name"] == first_name, "created key lost its name"

    # A mutable property: same physical key, no replacement planned.
    change = _preview(cfn, stack, _template(first_name, "second description"), "describe-only")
    assert change["Action"] == "Modify", f"description change planned {change['Action']!r}"
    assert change["Replacement"] == "False", (
        f"a Description change planned Replacement={change['Replacement']!r}, expected 'False'"
    )
    _apply(cfn, stack, "describe-only")
    assert _key_id(cfn, stack) == original, "a Description update swapped the physical key"
    in_place = apigw.get_api_key(apiKey=original)
    assert in_place["description"] == "second description", (
        f"GetApiKey description after the in-place update was {in_place['description']!r}"
    )

    # The create-only property: the plan names Name as requiring recreation.
    change = _preview(cfn, stack, _template(second_name, "second description"), "rename")
    assert change["Action"] == "Modify", f"rename planned {change['Action']!r}"
    assert change["Replacement"] == "True", (
        f"a Name change planned Replacement={change['Replacement']!r}, expected 'True'"
    )
    recreate = {
        d["Target"]["Name"]: d["Target"]["RequiresRecreation"]
        for d in change["Details"]
        if d["Target"]["Attribute"] == "Properties"
    }
    assert recreate == {"Name": "Always"}, f"property details planned {recreate!r}"
    _apply(cfn, stack, "rename")

    replacement = _key_id(cfn, stack)
    assert replacement != original, "the stack still points at the original key after a rename"
    renamed = apigw.get_api_key(apiKey=replacement)
    assert renamed["name"] == second_name, (
        f"replacement key name is {renamed['name']!r}, expected {second_name!r}"
    )
    assert renamed["description"] == "second description", (
        f"replacement key description is {renamed['description']!r}"
    )
    got = _refusal(lambda: apigw.get_api_key(apiKey=original))
    assert got == ("NotFoundException", "Invalid API Key identifier specified"), (
        f"reading the replaced key after the update gave {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
