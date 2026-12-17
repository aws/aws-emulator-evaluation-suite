"""non-provisionable-handle-in-cloudcontrol-stack-rejected-by-list-update-and-delete."""
from __future__ import annotations

import json
import re
import time
import uuid
from urllib.parse import urlsplit, urlunsplit

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "non-provisionable-handle-in-cloudcontrol-stack-rejected-by-list-update-and-delete"
GROUP = "provisioning-type"
SERVICES = ["cloudcontrol", "cloudformation"]

STACK_TYPE = "AWS::CloudFormation::Stack"
HANDLE_TYPE = "AWS::CloudFormation::WaitConditionHandle"
FIRST_TEMPLATE = {"Resources": {"Gate": {"Type": HANDLE_TYPE}}}
SECOND_TEMPLATE = {"Resources": {"Gate": {"Type": HANDLE_TYPE}, "Latch": {"Type": HANDLE_TYPE}}}
_SETTLED = {"SUCCESS", "FAILED", "CANCEL_COMPLETE"}


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; an accepted call fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"Cloud Control accepted the call: {answer!r}")


def _settle(ctx, cc, token):
    """The ProgressEvent of request ``token`` once it leaves IN_PROGRESS and PENDING."""
    left = ctx.time_left()
    budget = 240.0 if left is None else max(10.0, min(240.0, left - 60.0))
    stop = time.monotonic() + budget
    while True:
        event = cc.get_resource_request_status(RequestToken=token)["ProgressEvent"]
        if event["OperationStatus"] in _SETTLED:
            return event
        if time.monotonic() > stop:
            raise AssertionError(f"request still {event['OperationStatus']!r} after {budget:.0f}s")
        time.sleep(2.0)


def _drop_stack(cfn, name):
    """Delete the stack by name and wait until CloudFormation reports it deleted."""
    cfn.delete_stack(StackName=name)
    cfn.get_waiter("stack_delete_complete").wait(
        StackName=name, WaiterConfig={"Delay": 2, "MaxAttempts": 120}
    )


def _stack_ids(cc):
    """Every identifier Cloud Control lists for the stack type, across all pages."""
    found, token = [], None
    for _ in range(50):
        page = cc.list_resources(TypeName=STACK_TYPE, **({"NextToken": token} if token else {}))
        found.extend(d["Identifier"] for d in page.get("ResourceDescriptions", []))
        token = page.get("NextToken")
        if not token:
            return found
    raise AssertionError("ListResources for the stack type kept paging past 50 pages")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Cloud Control refuses LIST, UPDATE and DELETE on a NON_PROVISIONABLE type even while a stack
    it created holds one, and the same three operations on the FULLY_MUTABLE stack type succeed.

    Reference: https://docs.aws.amazon.com/cloudcontrolapi/latest/userguide/resource-types.html
    """
    cc = ctx.client("cloudcontrol")
    cfn = ctx.client("cloudformation")

    kinds = {
        name: cfn.describe_type(Type="RESOURCE", TypeName=name)["ProvisioningType"]
        for name in (HANDLE_TYPE, STACK_TYPE)
    }
    assert kinds == {HANDLE_TYPE: "NON_PROVISIONABLE", STACK_TYPE: "FULLY_MUTABLE"}, (
        f"the registry reports provisioning types {kinds!r}"
    )

    stack_name = ctx.unique_name("sim2real-xsvc-ccnp-")
    desired = {
        "StackName": stack_name,
        "TemplateBody": json.dumps(FIRST_TEMPLATE),
        "Tags": [{"Key": "sim2real", "Value": CHECK}],
    }
    started = cc.create_resource(
        TypeName=STACK_TYPE, DesiredState=json.dumps(desired), ClientToken=str(uuid.uuid4())
    )["ProgressEvent"]
    ctx.on_cleanup(lambda: _drop_stack(cfn, stack_name))
    created = _settle(ctx, cc, started["RequestToken"])
    assert created["OperationStatus"] == "SUCCESS", f"the stack create ended {created!r}"
    stack_id = created["Identifier"]
    assert re.fullmatch(
        rf"arn:[^:]+:cloudformation:{re.escape(ctx.region)}:{ctx.account}:stack/"
        rf"{re.escape(stack_name)}/[0-9a-f-]+",
        stack_id,
    ), f"the create reports identifier {stack_id!r}, not this stack's ARN"

    gate = cfn.describe_stack_resource(StackName=stack_id, LogicalResourceId="Gate")[
        "StackResourceDetail"
    ]
    assert (gate["ResourceType"], gate["ResourceStatus"]) == (HANDLE_TYPE, "CREATE_COMPLETE"), (
        f"CloudFormation reports the handle as {gate['ResourceType']!r} {gate['ResourceStatus']!r}"
    )
    handle_id = gate["PhysicalResourceId"]
    assert isinstance(handle_id, str) and handle_id, f"the handle has physical id {handle_id!r}"
    # The physical id carries a presigned query past the 1024-character Identifier bound.
    handle_ref = urlunsplit(urlsplit(handle_id)._replace(query="", fragment=""))
    assert 0 < len(handle_ref) <= 1024, f"the handle reference is {len(handle_ref)} characters"

    patch = json.dumps([{"op": "add", "path": "/Tags", "value": [{"Key": "k", "Value": "v"}]}])
    refused = {
        "LIST": _refusal(lambda: cc.list_resources(TypeName=HANDLE_TYPE)),
        "UPDATE": _refusal(lambda: cc.update_resource(
            TypeName=HANDLE_TYPE, Identifier=handle_ref, PatchDocument=patch
        )),
        "DELETE": _refusal(lambda: cc.delete_resource(TypeName=HANDLE_TYPE, Identifier=handle_ref)),
    }
    expected = {
        action: ("UnsupportedActionException", f"Resource type {HANDLE_TYPE} does not support "
                 f"{action} action")
        for action in refused
    }
    assert refused == expected, f"Cloud Control answered {refused!r} for the handle type"

    kept = cfn.describe_stack_resource(StackName=stack_id, LogicalResourceId="Gate")[
        "StackResourceDetail"
    ]
    assert (kept["PhysicalResourceId"], kept["ResourceStatus"]) == (handle_id, "CREATE_COMPLETE"), (
        f"after the refusals the handle reads {kept['ResourceStatus']!r} with "
        f"{'the same' if kept['PhysicalResourceId'] == handle_id else 'another'} physical id"
    )

    listed = _stack_ids(cc)
    assert stack_id in listed, f"ListResources for {STACK_TYPE} omits the stack among {len(listed)}"

    update = cc.update_resource(
        TypeName=STACK_TYPE,
        Identifier=stack_id,
        PatchDocument=json.dumps([
            {"op": "replace", "path": "/TemplateBody", "value": json.dumps(SECOND_TEMPLATE)}
        ]),
    )["ProgressEvent"]
    updated = _settle(ctx, cc, update["RequestToken"])
    assert updated["OperationStatus"] == "SUCCESS", f"the stack update ended {updated!r}"
    members = {
        r["LogicalResourceId"]: (r["ResourceType"], r["ResourceStatus"])
        for r in cfn.describe_stack_resources(StackName=stack_id)["StackResources"]
    }
    assert members == {
        "Gate": (HANDLE_TYPE, "CREATE_COMPLETE"),
        "Latch": (HANDLE_TYPE, "CREATE_COMPLETE"),
    }, f"after the template patch the stack holds {members!r}"

    removal = cc.delete_resource(TypeName=STACK_TYPE, Identifier=stack_id)["ProgressEvent"]
    removed = _settle(ctx, cc, removal["RequestToken"])
    assert removed["OperationStatus"] == "SUCCESS", f"the stack delete ended {removed!r}"
    status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    assert status == "DELETE_COMPLETE", f"CloudFormation reports the stack as {status!r}"
    gone = _refusal(lambda: cfn.describe_stacks(StackName=stack_name))
    assert gone == ("ValidationError", f"Stack with id {stack_name} does not exist"), (
        f"describing the deleted stack by name answered {gone!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
