"""deploy-event-bus-policy-update-without-changes-rejected-and-policy-kept."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-event-bus-policy-update-without-changes-rejected-and-policy-kept"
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
        "Parameters": {"Action": {"Type": "String"}},
        "Resources": {
            "Bus": {"Type": "AWS::Events::EventBus", "Properties": {
                "Name": bus, "Tags": [{"Key": "sim2real", "Value": CHECK}]}},
            "BusPolicy": {"Type": "AWS::Events::EventBusPolicy", "Properties": {
                "EventBusName": {"Ref": "Bus"},
                "StatementId": "AllowOwnAccountWrites",
                "Statement": {
                    "Effect": "Allow",
                    "Principal": {"AWS": {"Fn::Sub": "arn:${AWS::Partition}:iam::${AWS::AccountId}:root"}},
                    "Action": {"Ref": "Action"},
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


def _statements(ev, bus: str) -> list:
    """(Sid, Action) of each statement in the bus policy."""
    policy = json.loads(ev.describe_event_bus(Name=bus)["Policy"])
    return sorted((s["Sid"], s["Action"]) for s in policy["Statement"])


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; an unexpected success raises, quoting it."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An UpdateStack that changes nothing in a stack holding an EventBusPolicy is refused and the
    stack and policy stay as they were, while an Action change updates the same statement in place.
    """
    cfn = ctx.client("cloudformation")
    ev = ctx.client("events")
    stack = ctx.unique_name("sim2real-xsvc-nochg-")
    bus = ctx.unique_name("sim2real-xsvc-nochg-bus-")
    sid = "AllowOwnAccountWrites"

    cfn.create_stack(
        StackName=stack, TemplateBody=_template(bus),
        Parameters=[{"ParameterKey": "Action", "ParameterValue": "events:PutEvents"}],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _delete_stack(cfn, stack))
    created = _stack_status(cfn, stack)
    assert created == "CREATE_COMPLETE", f"stack create ended {created!r}"
    before = _statements(ev, bus)
    assert before == [(sid, "events:PutEvents")], f"after create the bus policy holds {before!r}"
    policy_id = cfn.describe_stack_resource(StackName=stack, LogicalResourceId="BusPolicy")[
        "StackResourceDetail"]["PhysicalResourceId"]

    got = _refusal(lambda: cfn.update_stack(
        StackName=stack, UsePreviousTemplate=True,
        Parameters=[{"ParameterKey": "Action", "UsePreviousValue": True}],
    ))
    assert got == ("ValidationError", "No updates are to be performed."), f"the no-op update gave {got!r}"
    status = cfn.describe_stacks(StackName=stack)["Stacks"][0]["StackStatus"]
    assert status == "CREATE_COMPLETE", f"the refused update moved the stack to {status!r}"
    assert _statements(ev, bus) == before, f"the refused update changed the policy to {_statements(ev, bus)!r}"

    cfn.update_stack(
        StackName=stack, UsePreviousTemplate=True,
        Parameters=[{"ParameterKey": "Action", "ParameterValue": "events:PutRule"}],
    )
    updated = _stack_status(cfn, stack)
    assert updated == "UPDATE_COMPLETE", f"the Action update ended {updated!r}"
    after = _statements(ev, bus)
    assert after == [(sid, "events:PutRule")], f"after the Action update the bus policy holds {after!r}"
    kept = cfn.describe_stack_resource(StackName=stack, LogicalResourceId="BusPolicy")[
        "StackResourceDetail"]["PhysicalResourceId"]
    assert kept == policy_id, "the in-place Action update replaced the BusPolicy"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
