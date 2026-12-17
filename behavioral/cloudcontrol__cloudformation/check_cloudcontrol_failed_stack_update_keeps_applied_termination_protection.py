"""cloudcontrol-failed-stack-update-keeps-applied-termination-protection."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cloudcontrol-failed-stack-update-keeps-applied-termination-protection"
GROUP = "cross-service"
SERVICES = ["cloudcontrol", "cloudformation"]

_TYPE = "AWS::CloudFormation::Stack"
_GOOD = {
    "AWSTemplateFormatVersion": "2010-09-09",
    "Resources": {"Anchor": {"Type": "AWS::CloudFormation::WaitConditionHandle"}},
}
_BROKEN = {
    "AWSTemplateFormatVersion": "2010-09-09",
    "Resources": {"Anchor": {"Type": "AWS::Nope::Thing"}},
}
_UNSETTLED = ("PENDING", "IN_PROGRESS")


def _finish(cc, token: str, budget_s: float = 300.0) -> dict:
    """The resource request's progress event once it is no longer pending or in progress."""
    limit = time.monotonic() + budget_s
    while True:
        event = cc.get_resource_request_status(RequestToken=token)["ProgressEvent"]
        if event["OperationStatus"] not in _UNSETTLED:
            return event
        if time.monotonic() > limit:
            raise AssertionError(f"resource request stayed {event['OperationStatus']!r} for {budget_s}s")
        time.sleep(2)


def _refusal(call) -> tuple:
    """(code, message) of the ClientError call() raises; an answer instead raises."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused, it answered {answer!r}")


def _wait_stack(cfn, stack_id: str, budget_s: float = 300.0) -> str:
    """The stack's status once no operation on it is in progress."""
    limit = time.monotonic() + budget_s
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if not status.endswith("_IN_PROGRESS"):
            return status
        if time.monotonic() > limit:
            raise AssertionError(f"stack stayed {status!r} for {budget_s}s")
        time.sleep(2)


def _discard(cfn, name: str) -> None:
    """Lift termination protection and delete the stack named ``name`` if CloudFormation holds one."""
    try:
        stack = cfn.describe_stacks(StackName=name)["Stacks"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ValidationError":
            return
        raise
    if stack["StackStatus"] == "DELETE_COMPLETE":
        return
    cfn.update_termination_protection(StackName=stack["StackId"], EnableTerminationProtection=False)
    cfn.delete_stack(StackName=stack["StackId"])
    status = _wait_stack(cfn, stack["StackId"])
    if status != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {status!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A Cloud Control stack update that fails on its template keeps the termination protection it
    already applied: the failed request is not rolled back, so the stack refuses deletion until a
    second patch lifts the protection.
    """
    cc = ctx.client("cloudcontrol")
    cfn = ctx.client("cloudformation")
    name = ctx.unique_name("sim2real-xsvc-ccnrb-")
    ctx.on_cleanup(lambda n=name: _discard(cfn, n))

    desired = {"StackName": name, "TemplateBody": json.dumps(_GOOD),
               "Tags": [{"Key": "sim2real", "Value": CHECK}]}
    made = _finish(cc, cc.create_resource(TypeName=_TYPE, DesiredState=json.dumps(desired))[
        "ProgressEvent"]["RequestToken"])
    assert made["OperationStatus"] == "SUCCESS", f"the stack create should succeed, got {made!r}"
    stack_id = made["Identifier"]
    before = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]
    assert (before["StackName"], before["StackStatus"], before["EnableTerminationProtection"]) == (
        name, "CREATE_COMPLETE", False), f"the new stack reads {before!r}"

    # The broken template is one CloudFormation itself refuses; its message is the reference.
    validated = _refusal(lambda: cfn.validate_template(TemplateBody=json.dumps(_BROKEN)))
    assert validated == ("ValidationError", "Template format error: Unrecognized resource types: "
                         "[AWS::Nope::Thing]"), f"ValidateTemplate answered {validated!r}"

    patch = [{"op": "replace", "path": "/EnableTerminationProtection", "value": True},
             {"op": "replace", "path": "/TemplateBody", "value": json.dumps(_BROKEN)}]
    failed = _finish(cc, cc.update_resource(TypeName=_TYPE, Identifier=stack_id,
                                            PatchDocument=json.dumps(patch))["ProgressEvent"]["RequestToken"])
    assert (failed["OperationStatus"], failed.get("ErrorCode"), failed["Operation"]) == (
        "FAILED", "GeneralServiceException", "UPDATE"), f"the mixed patch ended {failed!r}"
    assert failed.get("StatusMessage", "").startswith(validated[1] + " "), (
        f"the failure should carry CloudFormation's template refusal, got {failed.get('StatusMessage')!r}")

    # Not rolled back: the protection half stays applied while the template half never landed.
    after = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]
    assert (after["StackStatus"], after["EnableTerminationProtection"]) == ("CREATE_COMPLETE", True), (
        f"after the failed update the stack reads status {after['StackStatus']!r}, "
        f"protection {after['EnableTerminationProtection']!r}")
    body = cfn.get_template(StackName=stack_id)["TemplateBody"]
    body = json.loads(body) if isinstance(body, str) else body
    assert body == _GOOD, f"the stack's template changed to {body!r}"
    model = json.loads(cc.get_resource(TypeName=_TYPE, Identifier=stack_id)["ResourceDescription"]["Properties"])
    assert model.get("EnableTerminationProtection") is True, (
        f"Cloud Control reads protection {model.get('EnableTerminationProtection')!r}")
    held = _refusal(lambda: cfn.delete_stack(StackName=stack_id))
    assert held == ("ValidationError", f"Stack [{stack_id}] cannot be deleted while TerminationProtection "
                    "is enabled"), f"deleting the protected stack answered {held!r}"
    assert cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"] == "CREATE_COMPLETE"

    # Restore: a patch that only lifts the protection applies, and the stack then deletes.
    lift = [{"op": "replace", "path": "/EnableTerminationProtection", "value": False}]
    lifted = _finish(cc, cc.update_resource(TypeName=_TYPE, Identifier=stack_id,
                                            PatchDocument=json.dumps(lift))["ProgressEvent"]["RequestToken"])
    assert lifted["OperationStatus"] == "SUCCESS", f"lifting the protection ended {lifted!r}"
    gone = _finish(cc, cc.delete_resource(TypeName=_TYPE, Identifier=stack_id)["ProgressEvent"]["RequestToken"])
    assert gone["OperationStatus"] == "SUCCESS", f"the stack delete ended {gone!r}"
    final = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    assert final == "DELETE_COMPLETE", f"CloudFormation reads the deleted stack as {final!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
