"""stackset-create-without-registry-required-permission-model-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stackset-create-without-registry-required-permission-model-rejected"
GROUP = "error-semantics"
SERVICES = ["cloudcontrol", "cloudformation"]

_TYPE = "AWS::CloudFormation::StackSet"
_BODY = json.dumps(
    {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Marker": {"Type": "AWS::CloudFormation::WaitConditionHandle"}},
    }
)


def _refusal(call):
    """(code, message) of the ClientError call() raises; a call that succeeds raises instead."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was expected to be refused, yet it returned {answer!r}")


def _settle(cc, token: str, budget_s: float = 240.0) -> dict:
    """The progress event of a resource request once it leaves PENDING and IN_PROGRESS."""
    stop = time.monotonic() + budget_s
    while True:
        event = cc.get_resource_request_status(RequestToken=token)["ProgressEvent"]
        if event["OperationStatus"] not in ("PENDING", "IN_PROGRESS"):
            return event
        if time.monotonic() > stop:
            raise AssertionError(f"request still {event['OperationStatus']!r} after {budget_s}s")
        time.sleep(2)


def _drop_stack_set(cc, cfn, name: str) -> None:
    """Delete the stack set through Cloud Control unless CloudFormation no longer has it."""
    try:
        stack_set_id = cfn.describe_stack_set(StackSetName=name)["StackSet"]["StackSetId"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "StackSetNotFoundException":
            return
        raise
    token = cc.delete_resource(TypeName=_TYPE, Identifier=stack_set_id)["ProgressEvent"]["RequestToken"]
    event = _settle(cc, token)
    if event["OperationStatus"] != "SUCCESS" and event.get("ErrorCode") != "NotFound":
        raise AssertionError(f"stack set delete ended {event['OperationStatus']!r}: {event.get('ErrorCode')!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateResource for a stack set omitting PermissionModel, which the registry schema lists as
    required, is refused at once and CloudFormation holds no such stack set; adding the key creates
    one that DescribeStackSet reports with that permission model.
    """
    cc = ctx.client("cloudcontrol")
    cfn = ctx.client("cloudformation")

    schema = json.loads(cfn.describe_type(Type="RESOURCE", TypeName=_TYPE)["Schema"])
    required = schema.get("required")
    assert isinstance(required, list) and "PermissionModel" in required, (
        f"the registry schema of {_TYPE} should list PermissionModel as required, got {required!r}"
    )

    name = ctx.unique_name("sim2real-xsvc-ssreq-")
    ctx.on_cleanup(lambda n=name: _drop_stack_set(cc, cfn, n))
    partial = {"StackSetName": name, "TemplateBody": _BODY, "Tags": [{"Key": "sim2real", "Value": CHECK}]}

    got = _refusal(lambda: cc.create_resource(TypeName=_TYPE, DesiredState=json.dumps(partial)))
    # The schema's oneOf over TemplateBody and TemplateURL adds its own line ahead of the missing key.
    want = (
        "ValidationException",
        "Model validation failed (#: #: only 1 subschema matches out of 2\n"
        "#: required key [PermissionModel] not found)",
    )
    assert got == want, f"expected {want!r}, got {got!r}"

    absent = _refusal(lambda: cfn.describe_stack_set(StackSetName=name))
    assert absent == ("StackSetNotFoundException", f"StackSet {name} not found"), (
        f"the refused request must leave no stack set behind, describe answered {absent!r}"
    )

    complete = dict(partial, PermissionModel="SELF_MANAGED")
    token = cc.create_resource(TypeName=_TYPE, DesiredState=json.dumps(complete))["ProgressEvent"]["RequestToken"]
    event = _settle(cc, token)
    assert event["OperationStatus"] == "SUCCESS", f"the complete desired state should create, got {event!r}"

    live = cfn.describe_stack_set(StackSetName=name)["StackSet"]
    assert event.get("Identifier") == live["StackSetId"], (
        f"the request's identifier should be the StackSetId CloudFormation reports, "
        f"got shapes {event.get('Identifier', '')[:len(name) + 1]!r} and {live['StackSetId'][:len(name) + 1]!r}"
    )
    seen = (live["StackSetName"], live["PermissionModel"], live["Status"], json.loads(live["TemplateBody"]))
    assert seen == (name, "SELF_MANAGED", "ACTIVE", json.loads(_BODY)), (
        f"CloudFormation should hold the stack set as declared, got {seen!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
