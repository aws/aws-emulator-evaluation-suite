"""deploy-maintenance-window-target-id-getatt-survives-an-in-place-update."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-maintenance-window-target-id-getatt-survives-an-in-place-update"
GROUP = "deploy"
SERVICES = ["cloudformation", "ssm"]

_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_WINDOW = re.compile(r"^mw-[0-9a-f]{17}$")
_TERMINAL = {"CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
             "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
             "UPDATE_ROLLBACK_FAILED"}


def _await_stack(cfn, stack_id: str, ctx) -> str:
    """The stack's first terminal status, polled; REVIEW_IN_PROGRESS does not end the wait."""
    left = ctx.time_left()
    budget = min(300.0, left - 60.0) if left else 300.0
    deadline = time.monotonic() + budget
    seen = None
    while time.monotonic() < deadline:
        seen = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if seen in _TERMINAL:
            return seen
        time.sleep(2)
    raise AssertionError(f"stack not terminal after {budget:.0f}s; last {seen!r}")


def _remove_stack(cfn, stack_id: str, ctx) -> None:
    cfn.delete_stack(StackName=stack_id)
    final = _await_stack(cfn, stack_id, ctx)
    if final != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete finished as {final!r}")


def _code_and_message(fn) -> tuple[str, str]:
    """What ``fn`` is refused with; an accepted call raises with its answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused; it answered {answer!r}")


def _body(window_name: str, target_name: str, owner: str, tag_value: str) -> str:
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Window": {"Type": "AWS::SSM::MaintenanceWindow", "Properties": {
                "Name": window_name, "Schedule": "cron(0 4 ? * SUN *)", "Duration": 1,
                "Cutoff": 0, "AllowUnassociatedTargets": False,
                "Tags": [{"Key": "sim2real", "Value": CHECK}],
            }},
            "Target": {"Type": "AWS::SSM::MaintenanceWindowTarget", "Properties": {
                "WindowId": {"Ref": "Window"}, "ResourceType": "INSTANCE", "Name": target_name,
                "OwnerInformation": owner,
                "Targets": [{"Key": "tag:sim2real-mwt-getatt", "Values": [tag_value]}],
            }},
        },
        "Outputs": {
            "WindowId": {"Value": {"Ref": "Window"}},
            "TargetAttr": {"Value": {"Fn::GetAtt": ["Target", "WindowTargetId"]}},
            "TargetRef": {"Value": {"Ref": "Target"}},
        },
    })


def _outputs(cfn, stack_id: str) -> dict:
    stack = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]
    return {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}


def _registered(ssm, window_id: str) -> dict:
    """WindowTargetId to OwnerInformation for every target SSM lists on the window."""
    pages = ssm.get_paginator("describe_maintenance_window_targets").paginate(WindowId=window_id)
    return {t["WindowTargetId"]: t.get("OwnerInformation") for p in pages for t in p["Targets"]}


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """WindowTargetId of AWS::SSM::MaintenanceWindowTarget is the id SSM minted, read by Fn::GetAtt;
    an in-place OwnerInformation update keeps it, and SSM shows the new value under that same id.
    """
    cfn = ctx.client("cloudformation")
    ssm = ctx.client("ssm")
    window_name = ctx.unique_name("sim2real-xsvc-mwtga-")
    target_name = ctx.unique_name("sim2real-xsvc-mwtga-t-")
    tag_value = ctx.unique_name("nomatch-")

    stack_id = cfn.create_stack(
        StackName=ctx.unique_name("sim2real-xsvc-mwtga-stk-"),
        TemplateBody=_body(window_name, target_name, "first-owner", tag_value),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _remove_stack(cfn, sid, ctx))
    status = _await_stack(cfn, stack_id, ctx)
    assert status == "CREATE_COMPLETE", f"the stack must deploy; it finished {status!r}"

    out = _outputs(cfn, stack_id)
    window_id, target_id = out.get("WindowId", ""), out.get("TargetAttr", "")
    assert _WINDOW.match(window_id), f"Ref of the window must be an mw- id; got {window_id!r}"
    assert _UUID.match(target_id), f"GetAtt WindowTargetId must be a lowercase UUID; got {target_id!r}"
    assert out.get("TargetRef") == target_id, (
        f"Ref of the target must equal GetAtt WindowTargetId; Ref gave {out.get('TargetRef')!r}")
    assert _registered(ssm, window_id) == {target_id: "first-owner"}, (
        f"SSM must list exactly the GetAtt target id on the window; got {_registered(ssm, window_id)!r}")

    cfn.update_stack(StackName=stack_id,
                     TemplateBody=_body(window_name, target_name, "second-owner", tag_value))
    status = _await_stack(cfn, stack_id, ctx)
    assert status == "UPDATE_COMPLETE", f"the OwnerInformation update must apply; it finished {status!r}"

    after = _outputs(cfn, stack_id)
    assert (after.get("WindowId"), after.get("TargetAttr")) == (window_id, target_id), (
        "an OwnerInformation change is applied in place, so neither id may change; got "
        f"window same={after.get('WindowId') == window_id}, target same={after.get('TargetAttr') == target_id}")
    assert _registered(ssm, window_id) == {target_id: "second-owner"}, (
        f"SSM must show the new OwnerInformation under the same id; got {_registered(ssm, window_id)!r}")

    _remove_stack(cfn, stack_id, ctx)
    code, message = _code_and_message(lambda: ssm.get_maintenance_window(WindowId=window_id))
    got = (code, message.replace(window_id, "<id>"))
    assert got == ("DoesNotExistException", "Maintenance window <id> does not exist"), (
        f"the deleted stack's window must be gone; got {got!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
