"""deploy-event-bus-policy-statement-id-change-replaces-the-statement."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-event-bus-policy-statement-id-change-replaces-the-statement"
GROUP = "deploy"
SERVICES = ["cloudformation", "events"]

_TERMINAL = {
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE", "UPDATE_ROLLBACK_FAILED", "UPDATE_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED",
}


def _template(bus: str) -> str:
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Parameters": {"Sid": {"Type": "String"}},
        "Resources": {
            "Bus": {"Type": "AWS::Events::EventBus", "Properties": {
                "Name": bus, "Tags": [{"Key": "sim2real", "Value": CHECK}]}},
            "BusPolicy": {"Type": "AWS::Events::EventBusPolicy", "Properties": {
                "EventBusName": {"Ref": "Bus"},
                "StatementId": {"Ref": "Sid"},
                "Statement": {
                    "Effect": "Allow",
                    "Principal": {"AWS": {"Fn::Sub": "arn:${AWS::Partition}:iam::${AWS::AccountId}:root"}},
                    "Action": "events:PutEvents",
                    "Resource": {"Fn::GetAtt": ["Bus", "Arn"]},
                },
            }},
        },
    })


def _stack_status(cfn, stack: str, budget_s: float = 600.0) -> str:
    """Poll until the stack reaches a terminal status; a stack that is gone reads DELETE_COMPLETE."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            status = cfn.describe_stacks(StackName=stack)["Stacks"][0]["StackStatus"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ValidationError" and "does not exist" in exc.response["Error"]["Message"]:
                return "DELETE_COMPLETE"
            raise
        if status in _TERMINAL:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {status!r} after {budget_s:.0f}s")
        time.sleep(5)


def _delete_stack(cfn, stack: str) -> None:
    cfn.delete_stack(StackName=stack)
    status = _stack_status(cfn, stack)
    if status != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {status!r}")


def _sids(ev, bus: str) -> set:
    policy = ev.describe_event_bus(Name=bus).get("Policy")
    return {s["Sid"] for s in json.loads(policy)["Statement"]} if policy else set()


@tags("axis:happy-path", "cap:c3", "concern:deploy", "plane:control")
def run(ctx) -> None:
    """Changing an EventBusPolicy's StatementId in a stack update is a replacement: the change set
    says so, and afterwards the bus policy holds only the new statement id.
    """
    cfn = ctx.client("cloudformation")
    ev = ctx.client("events")
    stack = ctx.unique_name("sim2real-xsvc-sidrepl-")
    bus = ctx.unique_name("sim2real-xsvc-sidrepl-bus-")
    first, second = "AllowOwnAccountV1", "AllowOwnAccountV2"

    cfn.create_stack(
        StackName=stack, TemplateBody=_template(bus),
        Parameters=[{"ParameterKey": "Sid", "ParameterValue": first}],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _delete_stack(cfn, stack))
    created = _stack_status(cfn, stack)
    assert created == "CREATE_COMPLETE", f"stack create ended {created!r}"
    assert _sids(ev, bus) == {first}, f"after create the bus policy holds sids {sorted(_sids(ev, bus))!r}"
    old_id = cfn.describe_stack_resource(StackName=stack, LogicalResourceId="BusPolicy")[
        "StackResourceDetail"]["PhysicalResourceId"]

    change_set = cfn.create_change_set(
        StackName=stack, ChangeSetName="rename-sid", ChangeSetType="UPDATE", UsePreviousTemplate=True,
        Parameters=[{"ParameterKey": "Sid", "ParameterValue": second}],
    )["Id"]
    deadline = time.monotonic() + 180.0
    described = cfn.describe_change_set(ChangeSetName=change_set)
    while described["Status"] not in ("CREATE_COMPLETE", "FAILED") and time.monotonic() < deadline:
        time.sleep(3)
        described = cfn.describe_change_set(ChangeSetName=change_set)
    assert described["Status"] == "CREATE_COMPLETE", f"change set ended {described['Status']!r}"
    changes = {
        c["ResourceChange"]["LogicalResourceId"]: c["ResourceChange"] for c in described["Changes"]
    }
    assert set(changes) == {"BusPolicy"}, f"change set touches {sorted(changes)!r}, expected BusPolicy only"
    assert changes["BusPolicy"]["Action"] == "Modify", f"BusPolicy action {changes['BusPolicy']['Action']!r}"
    assert changes["BusPolicy"]["Replacement"] == "True", (
        f"BusPolicy Replacement {changes['BusPolicy']['Replacement']!r}, expected 'True'"
    )

    cfn.execute_change_set(ChangeSetName=change_set)
    updated = _stack_status(cfn, stack)
    assert updated == "UPDATE_COMPLETE", f"stack update ended {updated!r}"
    assert _sids(ev, bus) == {second}, (
        f"after the replacement the bus policy holds sids {sorted(_sids(ev, bus))!r}, expected only {second!r}"
    )
    new_id = cfn.describe_stack_resource(StackName=stack, LogicalResourceId="BusPolicy")[
        "StackResourceDetail"]["PhysicalResourceId"]
    assert new_id != old_id, "the replaced BusPolicy kept its physical id"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
