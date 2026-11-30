"""deploy-cfn-archive-name-held-by-stack-rejects-direct-create."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-archive-name-held-by-stack-rejects-direct-create"
GROUP = "deploy"
SERVICES = ["cloudformation", "events"]

_STACK_PATTERN = {"source": ["com.example.shipping"]}
_STACK_NOTE = "shipment events owned by the stack"
_DIRECT_NOTE = "shipment events created directly"


def _stack_body() -> str:
    """A bus and an archive of it, both named by parameters."""
    return json.dumps(
        {
            "AWSTemplateFormatVersion": "2010-09-09",
            "Parameters": {"Bus": {"Type": "String"}, "Store": {"Type": "String"}},
            "Resources": {
                "ShipBus": {"Type": "AWS::Events::EventBus", "Properties": {"Name": {"Ref": "Bus"}}},
                "ShipStore": {
                    "Type": "AWS::Events::Archive",
                    "Properties": {
                        "ArchiveName": {"Ref": "Store"},
                        "SourceArn": {"Fn::GetAtt": ["ShipBus", "Arn"]},
                        "EventPattern": _STACK_PATTERN,
                        "RetentionDays": 1,
                        "Description": _STACK_NOTE,
                    },
                },
            },
        }
    )


def _status_when_settled(cfn, stack: str, budget_s: float) -> str:
    deadline = time.monotonic() + budget_s
    while True:
        status = cfn.describe_stacks(StackName=stack)["Stacks"][0]["StackStatus"]
        if not status.endswith("_IN_PROGRESS"):
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {status!r} after {budget_s}s")
        time.sleep(2)


def _stack_deleted(cfn, stack: str, budget_s: float = 240) -> None:
    """Delete the stack, then poll until DescribeStacks no longer finds it or reports it deleted."""
    cfn.delete_stack(StackName=stack)
    deadline = time.monotonic() + budget_s
    while time.monotonic() < deadline:
        try:
            status = cfn.describe_stacks(StackName=stack)["Stacks"][0]["StackStatus"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ValidationError":
                return
            raise
        if status == "DELETE_COMPLETE":
            return
        if status == "DELETE_FAILED":
            raise AssertionError("stack delete ended in DELETE_FAILED")
        time.sleep(2)
    raise AssertionError(f"stack not deleted within {budget_s}s")


def _undo(call, *gone_codes: str):
    """A cleanup running ``call``; only the resource's own not-found codes are swallowed."""

    def go() -> None:
        try:
            call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return go


def _failure(call) -> tuple[str, str]:
    """(code, message) of ``call``'s ClientError; a call that succeeds raises."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, it returned {answer!r}")


@tags(
    "axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control"
)
def run(ctx) -> None:
    """An archive a stack provisions holds its name in EventBridge: a direct CreateArchive of that
    name is refused and leaves the stack's archive as it was, and succeeds once the stack is gone.

    Reference: https://docs.aws.amazon.com/eventbridge/latest/APIReference/API_CreateArchive.html
    """
    cfn = ctx.client("cloudformation")
    events = ctx.client("events")
    base = ctx.unique_name("sim2real-xsvc-hld")
    stack, stack_bus, held = f"{base}-stack", f"{base}-stackbus", f"{base}-store"
    own_bus, neighbour = f"{base}-ownbus", f"{base}-spare"

    own_bus_arn = events.create_event_bus(
        Name=own_bus, Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["EventBusArn"]
    assert re.match(
        rf"^arn:aws[a-z-]*:events:[a-z0-9-]+:\d{{12}}:event-bus/{re.escape(own_bus)}$", own_bus_arn
    ), f"CreateEventBus returned {own_bus_arn!r}, not an event-bus ARN of {own_bus!r}"
    ctx.on_cleanup(
        _undo(lambda: events.delete_event_bus(Name=own_bus), "ResourceNotFoundException")
    )

    ctx.on_cleanup(lambda: _stack_deleted(cfn, stack))
    cfn.create_stack(
        StackName=stack,
        TemplateBody=_stack_body(),
        Parameters=[
            {"ParameterKey": "Bus", "ParameterValue": stack_bus},
            {"ParameterKey": "Store", "ParameterValue": held},
        ],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    status = _status_when_settled(cfn, stack, 300)
    assert status == "CREATE_COMPLETE", f"stack create ended in {status!r}"
    stack_bus_arn = events.describe_event_bus(Name=stack_bus)["Arn"]

    # Legal neighbour: the same direct create under a free name succeeds.
    events.create_archive(
        ArchiveName=neighbour, EventSourceArn=own_bus_arn, Description=_DIRECT_NOTE
    )
    ctx.on_cleanup(
        _undo(lambda: events.delete_archive(ArchiveName=neighbour), "ResourceNotFoundException")
    )
    spare = events.describe_archive(ArchiveName=neighbour)
    assert spare["EventSourceArn"] == own_bus_arn, (
        f"the neighbour archive reads source {spare['EventSourceArn']!r}"
    )

    clash = _failure(
        lambda: events.create_archive(
            ArchiveName=held, EventSourceArn=own_bus_arn, Description=_DIRECT_NOTE
        )
    )
    clash_code, clash_message = clash
    assert (
        clash_code == "ResourceAlreadyExistsException"
        and clash_message.startswith("Archive ")
        and clash_message.endswith(" already exists.")
        and held in clash_message
    ), (
        f"a direct create of the stack's archive name should be refused, got {clash!r}"
    )
    kept = events.describe_archive(ArchiveName=held)
    assert (kept["EventSourceArn"], kept["Description"]) == (stack_bus_arn, _STACK_NOTE), (
        f"the refused create changed the stack's archive: {kept['EventSourceArn']!r}, "
        f"{kept['Description']!r}"
    )
    assert json.loads(kept["EventPattern"]) == _STACK_PATTERN, (
        f"the stack's archive pattern now reads {kept['EventPattern']!r}"
    )

    _stack_deleted(cfn, stack)
    freed = _failure(lambda: events.describe_archive(ArchiveName=held))
    freed_code, freed_message = freed
    assert (
        freed_code == "ResourceNotFoundException"
        and freed_message.startswith("Archive ")
        and freed_message.endswith(" does not exist.")
        and held in freed_message
    ), (
        f"deleting the stack should delete its archive, got {freed!r}"
    )

    ctx.on_cleanup(
        _undo(lambda: events.delete_archive(ArchiveName=held), "ResourceNotFoundException")
    )
    events.create_archive(ArchiveName=held, EventSourceArn=own_bus_arn, Description=_DIRECT_NOTE)
    taken = events.describe_archive(ArchiveName=held)
    assert (taken["EventSourceArn"], taken["Description"]) == (own_bus_arn, _DIRECT_NOTE), (
        f"the name freed by the stack delete reads {taken['EventSourceArn']!r}, "
        f"{taken['Description']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
