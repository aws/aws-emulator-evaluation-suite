"""update-stack-previous-template-retain-except-on-create-deletes-the-new-retained-parameter."""

from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-stack-previous-template-retain-except-on-create-deletes-the-new-retained-parameter"
GROUP = "stack-failure-options"
SERVICES = ["cloudformation"]

_LABEL = [{"Key": "sim2real", "Value": CHECK}]
# Arm=grow adds a Retain parameter and, after it, a wait condition no one signals, so the update
# fails only once the parameter exists.
_TEMPLATE = json.dumps({
    "Parameters": {
        "Arm": {"Type": "String", "AllowedValues": ["base", "grow"], "Default": "base"},
        "KeptName": {"Type": "String"},
    },
    "Conditions": {"Growing": {"Fn::Equals": [{"Ref": "Arm"}, "grow"]}},
    "Resources": {
        "Signal": {"Type": "AWS::CloudFormation::WaitConditionHandle"},
        "Kept": {"Type": "AWS::SSM::Parameter", "Condition": "Growing",
                 "DeletionPolicy": "Retain", "UpdateReplacePolicy": "Retain",
                 "Properties": {"Name": {"Ref": "KeptName"}, "Type": "String", "Value": "made"}},
        "Gate": {"Type": "AWS::CloudFormation::WaitCondition", "Condition": "Growing",
                 "DependsOn": "Kept",
                 "Properties": {"Handle": {"Ref": "Signal"}, "Timeout": "1"}},
    },
})
_TERMINAL = {"CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
             "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE", "UPDATE_ROLLBACK_FAILED",
             "UPDATE_FAILED", "DELETE_COMPLETE", "DELETE_FAILED"}


def _bound(ctx, cap: float) -> float:
    left = ctx.time_left()
    left = 900.0 if left is None else left
    return time.monotonic() + max(5.0, min(cap, left - 90.0))


def _final(ctx, cfn, stack_id: str) -> dict:
    """The stack once its status is terminal."""
    stop = _bound(ctx, 600.0)
    while True:
        stack = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]
        if stack["StackStatus"] in _TERMINAL:
            return stack
        if time.monotonic() > stop:
            raise AssertionError(f"the stack is still {stack['StackStatus']!r} at the deadline")
        time.sleep(2)


def _remove_stack(ctx, cfn, stack_id: str) -> None:
    cfn.delete_stack(StackName=stack_id)
    stop = _bound(ctx, 300.0)
    while cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"] != "DELETE_COMPLETE":
        if time.monotonic() > stop:
            raise AssertionError("the stack did not reach DELETE_COMPLETE in its cleanup budget")
        time.sleep(2)


def _remove_parameter(ssm, name: str) -> None:
    try:
        ssm.delete_parameter(Name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ParameterNotFound":
            raise


def _kept_statuses(cfn, stack_id: str) -> set:
    """Every status the stack's events record for the Kept resource."""
    seen = set()
    for page in cfn.get_paginator("describe_stack_events").paginate(StackName=stack_id):
        seen |= {e["ResourceStatus"] for e in page["StackEvents"] if e["LogicalResourceId"] == "Kept"}
    return seen


def _lookup(ssm, name: str):
    """GetParameter's value for ``name``, or the ``(code, message)`` it is refused with."""
    try:
        return ssm.get_parameter(Name=name)["Parameter"]["Value"]
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")


def _launch(ctx, cfn, ssm, label: str) -> tuple:
    """A base-arm stack whose KeptName is a fresh parameter name; returns (stack id, name)."""
    kept = "/" + ctx.unique_name(f"sim2real-cfn-reoc-{label}-")
    ctx.on_cleanup(lambda: _remove_parameter(ssm, kept))
    name = ctx.unique_name(f"sim2real-cfn-reoc-{label}-")
    stack_id = cfn.create_stack(StackName=name, TemplateBody=_TEMPLATE, Tags=_LABEL,
                                Parameters=[{"ParameterKey": "KeptName", "ParameterValue": kept}])["StackId"]
    ctx.on_cleanup(lambda: _remove_stack(ctx, cfn, stack_id))
    assert re.fullmatch(
        rf"arn:aws:cloudformation:{re.escape(ctx.region)}:{ctx.account}:stack/{re.escape(name)}/[0-9a-f-]{{36}}",
        stack_id), "CreateStack's StackId is not this stack's ARN in this account and Region"
    return stack_id, kept


def _grow(cfn, stack_id: str, **extra) -> None:
    """UpdateStack on the previous template, changing only the Arm parameter."""
    cfn.update_stack(StackName=stack_id, UsePreviousTemplate=True, Parameters=[
        {"ParameterKey": "Arm", "ParameterValue": "grow"},
        {"ParameterKey": "KeptName", "UsePreviousValue": True}], **extra)


@tags("axis:happy-path", "cap:c3", "concern:representation", "plane:control")
def run(ctx) -> None:
    """RetainExceptOnCreate sent with UpdateStack on the previous template makes the failed update's
    rollback delete the Retain parameter it created; the same update without it leaves the parameter.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-attribute-deletionpolicy.html"""
    cfn, ssm = ctx.client("cloudformation"), ctx.client("ssm")
    flagged, flagged_kept = _launch(ctx, cfn, ssm, "on")
    plain, plain_kept = _launch(ctx, cfn, ssm, "off")
    for stack_id in (flagged, plain):
        status = _final(ctx, cfn, stack_id)["StackStatus"]
        assert status == "CREATE_COMPLETE", f"a base-arm stack ended {status!r}"

    _grow(cfn, flagged, RetainExceptOnCreate=True)
    _grow(cfn, plain)
    ends = {label: _final(ctx, cfn, sid)["StackStatus"] for label, sid in
            (("with RetainExceptOnCreate", flagged), ("without it", plain))}
    assert set(ends.values()) == {"UPDATE_ROLLBACK_COMPLETE"}, f"the failed updates ended {ends!r}"
    for label, sid in (("with RetainExceptOnCreate", flagged), ("without it", plain)):
        statuses = _kept_statuses(cfn, sid)
        assert "CREATE_COMPLETE" in statuses, (
            f"the update {label} never created the Retain parameter: its events read {sorted(statuses)!r}")

    survivor, removed = _lookup(ssm, plain_kept), _lookup(ssm, flagged_kept)
    assert survivor == "made", (
        f"without RetainExceptOnCreate the rollback should keep the Retain parameter; "
        f"GetParameter answered {survivor!r}")
    assert removed == ("ParameterNotFound", ""), (
        f"with RetainExceptOnCreate the rollback should delete the parameter it created; "
        f"GetParameter answered {removed!r}")
    held = {r["LogicalResourceId"] for r in cfn.describe_stack_resources(StackName=flagged)["StackResources"]}
    assert held == {"Signal"}, f"the rolled-back stack still lists {sorted(held)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
