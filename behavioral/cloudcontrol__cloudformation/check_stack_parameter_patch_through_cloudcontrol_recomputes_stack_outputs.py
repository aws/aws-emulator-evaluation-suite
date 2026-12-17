"""stack-parameter-patch-through-cloudcontrol-recomputes-stack-outputs."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stack-parameter-patch-through-cloudcontrol-recomputes-stack-outputs"
GROUP = "cross-service"
SERVICES = ["cloudcontrol", "cloudformation"]

_TYPE = "AWS::CloudFormation::Stack"
_TEMPLATE = json.dumps(
    {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Parameters": {"Greeting": {"Type": "String"}},
        "Resources": {"Marker": {"Type": "AWS::CloudFormation::WaitConditionHandle"}},
        "Outputs": {"Echo": {"Value": {"Fn::Sub": "${Greeting}/${AWS::StackName}"}}},
    }
)


def _settle(cc, token: str, budget_s: float = 300.0) -> dict:
    """The progress event of a resource request once it leaves PENDING and IN_PROGRESS."""
    stop = time.monotonic() + budget_s
    while True:
        event = cc.get_resource_request_status(RequestToken=token)["ProgressEvent"]
        if event["OperationStatus"] not in ("PENDING", "IN_PROGRESS"):
            return event
        if time.monotonic() > stop:
            raise AssertionError(f"request still {event['OperationStatus']!r} after {budget_s}s")
        time.sleep(2)


def _refusal(call) -> tuple:
    """(code, message) of the ClientError call() raises; a call that succeeds raises instead."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was expected to be refused, yet it returned {answer!r}")


def _stack(cfn, stack_id: str) -> dict:
    return cfn.describe_stacks(StackName=stack_id)["Stacks"][0]


def _remove(cc, cfn, name: str) -> None:
    """Delete the stack through Cloud Control unless CloudFormation has none live by that name."""
    try:
        stack_id = cfn.describe_stacks(StackName=name)["Stacks"][0]["StackId"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ValidationError":
            return
        raise
    event = _settle(cc, cc.delete_resource(TypeName=_TYPE, Identifier=stack_id)["ProgressEvent"]["RequestToken"])
    if event["OperationStatus"] != "SUCCESS" and event.get("ErrorCode") != "NotFound":
        raise AssertionError(f"stack delete ended {event['OperationStatus']!r}: {event.get('ErrorCode')!r}")


@tags("axis:happy-path", "cap:c3", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A stack created through Cloud Control is a CloudFormation stack: a parameter patch updates it
    in place and re-evaluates its outputs, and a Cloud Control delete leaves it DELETE_COMPLETE,
    after which CloudFormation refuses to update it.
    """
    cc = ctx.client("cloudcontrol")
    cfn = ctx.client("cloudformation")
    name = ctx.unique_name("sim2real-xsvc-ccstk-")
    ctx.on_cleanup(lambda n=name: _remove(cc, cfn, n))

    desired = {
        "StackName": name,
        "TemplateBody": _TEMPLATE,
        "Parameters": {"Greeting": "first"},
        "Tags": [{"Key": "sim2real", "Value": CHECK}],
    }
    created = _settle(cc, cc.create_resource(TypeName=_TYPE, DesiredState=json.dumps(desired))["ProgressEvent"]["RequestToken"])
    assert created["OperationStatus"] == "SUCCESS", f"stack create should succeed, got {created!r}"
    stack_id = created["Identifier"]

    before = _stack(cfn, stack_id)
    outputs = {o["OutputKey"]: o["OutputValue"] for o in before.get("Outputs", [])}
    seen = (before["StackName"], before["StackStatus"], outputs)
    assert seen == (name, "CREATE_COMPLETE", {"Echo": f"first/{name}"}), (
        f"CloudFormation should hold the stack Cloud Control created, got {seen!r}"
    )
    marker = cfn.describe_stack_resource(StackName=stack_id, LogicalResourceId="Marker")["StackResourceDetail"]

    patch = [{"op": "replace", "path": "/Parameters/Greeting", "value": "second"}]
    token = cc.update_resource(TypeName=_TYPE, Identifier=stack_id, PatchDocument=json.dumps(patch))[
        "ProgressEvent"]["RequestToken"]
    updated = _settle(cc, token)
    assert updated["OperationStatus"] == "SUCCESS", f"the parameter patch should apply, got {updated!r}"

    after = _stack(cfn, stack_id)
    params = {p["ParameterKey"]: p["ParameterValue"] for p in after.get("Parameters", [])}
    outputs = {o["OutputKey"]: o["OutputValue"] for o in after.get("Outputs", [])}
    seen = (after["StackId"], after["StackStatus"], params, outputs)
    assert seen == (stack_id, "UPDATE_COMPLETE", {"Greeting": "second"}, {"Echo": f"second/{name}"}), (
        f"the same stack should be updated with the new parameter and output, got {seen!r}"
    )
    kept = cfn.describe_stack_resource(StackName=stack_id, LogicalResourceId="Marker")["StackResourceDetail"]
    assert kept["PhysicalResourceId"] == marker["PhysicalResourceId"], (
        "a parameter-only update should not replace the stack's unchanged resource"
    )

    gone = _settle(cc, cc.delete_resource(TypeName=_TYPE, Identifier=stack_id)["ProgressEvent"]["RequestToken"])
    assert gone["OperationStatus"] == "SUCCESS", f"stack delete should succeed, got {gone!r}"
    final = _stack(cfn, stack_id)["StackStatus"]
    assert final == "DELETE_COMPLETE", f"CloudFormation should report the stack deleted, got {final!r}"
    dead = _refusal(lambda: cfn.update_stack(
        StackName=stack_id, UsePreviousTemplate=True,
        Parameters=[{"ParameterKey": "Greeting", "ParameterValue": "third"}]))
    want = ("ValidationError", f"Stack:{stack_id} is in DELETE_COMPLETE state and can not be updated.")
    assert dead == want, f"an update of the deleted stack should be refused as {want!r}, got {dead!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
