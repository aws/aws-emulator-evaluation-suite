"""deploy-cfn-archive-rename-replaces-archive."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-archive-rename-replaces-archive"
GROUP = "deploy"
SERVICES = ["cloudformation", "events"]

_FILTER = {"source": ["com.example.billing"], "detail-type": ["InvoiceIssued"]}
_KEEP_DAYS = 3
_NOTE = "billing events kept for replay"
_ARN = r"^arn:aws[a-z-]*:events:[a-z0-9-]+:\d{{12}}:{kind}/{name}$"


def _template_body() -> str:
    """A custom bus and one archive of it, the archive named by a parameter."""
    return json.dumps(
        {
            "AWSTemplateFormatVersion": "2010-09-09",
            "Parameters": {
                "BusName": {"Type": "String"},
                "ArchiveLabel": {"Type": "String"},
            },
            "Resources": {
                "Bus": {
                    "Type": "AWS::Events::EventBus",
                    "Properties": {"Name": {"Ref": "BusName"}},
                },
                "Store": {
                    "Type": "AWS::Events::Archive",
                    "Properties": {
                        "ArchiveName": {"Ref": "ArchiveLabel"},
                        "SourceArn": {"Fn::GetAtt": ["Bus", "Arn"]},
                        "EventPattern": _FILTER,
                        "RetentionDays": _KEEP_DAYS,
                        "Description": _NOTE,
                    },
                },
            },
            "Outputs": {
                "StoreArn": {"Value": {"Fn::GetAtt": ["Store", "Arn"]}},
                "BusArn": {"Value": {"Fn::GetAtt": ["Bus", "Arn"]}},
            },
        }
    )


def _params(bus: str, archive: str) -> list[dict]:
    return [
        {"ParameterKey": "BusName", "ParameterValue": bus},
        {"ParameterKey": "ArchiveLabel", "ParameterValue": archive},
    ]


def _settle(cfn, stack: str, deadline: float) -> dict:
    """Poll the stack until its status is no longer in progress; return the description."""
    while True:
        desc = cfn.describe_stacks(StackName=stack)["Stacks"][0]
        if not desc["StackStatus"].endswith("_IN_PROGRESS"):
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {desc['StackStatus']!r} at its deadline")
        time.sleep(2)


def _change_set_ready(cfn, stack: str, change_set: str, deadline: float) -> dict:
    while True:
        cs = cfn.describe_change_set(StackName=stack, ChangeSetName=change_set)
        if cs["Status"] in ("CREATE_COMPLETE", "FAILED"):
            return cs
        if time.monotonic() > deadline:
            raise AssertionError(f"change set still {cs['Status']!r} at its deadline")
        time.sleep(2)


def _remove_stack(cfn, stack: str) -> None:
    """Delete the stack and wait for DELETE_COMPLETE; any other ending raises."""
    cfn.delete_stack(StackName=stack)
    deadline = time.monotonic() + 240
    while True:
        try:
            status = cfn.describe_stacks(StackName=stack)["Stacks"][0]["StackStatus"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ValidationError":
                return
            raise
        if status == "DELETE_COMPLETE":
            return
        if status == "DELETE_FAILED" or time.monotonic() > deadline:
            raise AssertionError(f"stack delete ended in {status!r}")
        time.sleep(2)


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the error ``call`` raises; a success raises instead."""
    try:
        outcome = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call succeeded with {outcome!r}")


def _physical_id(cfn, stack: str) -> str:
    res = cfn.describe_stack_resource(StackName=stack, LogicalResourceId="Store")
    return res["StackResourceDetail"]["PhysicalResourceId"]


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Changing an AWS::Events::Archive's ArchiveName replaces it: a change set marks the
    replacement, the archive under the new name keeps the bus and settings, the old one is gone.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-events-archive.html
    """
    cfn = ctx.client("cloudformation")
    events = ctx.client("events")
    base = ctx.unique_name("sim2real-xsvc-arn")
    stack = f"{base}-stack"
    bus = f"{base}-bus"
    first, second = f"{base}-one", f"{base}-two"
    body = _template_body()

    deadline = time.monotonic() + 420
    ctx.on_cleanup(lambda: _remove_stack(cfn, stack))
    cfn.create_stack(
        StackName=stack,
        TemplateBody=body,
        Parameters=_params(bus, first),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    created = _settle(cfn, stack, deadline)
    assert created["StackStatus"] == "CREATE_COMPLETE", (
        f"create ended in {created['StackStatus']!r}"
    )
    outputs = {o["OutputKey"]: o["OutputValue"] for o in created["Outputs"]}
    bus_arn = events.describe_event_bus(Name=bus)["Arn"]
    assert re.match(_ARN.format(kind="event-bus", name=re.escape(bus)), bus_arn), (
        f"bus Arn {bus_arn!r} is not an event-bus ARN of {bus!r}"
    )
    assert outputs["BusArn"] == bus_arn, f"bus Arn output {outputs['BusArn']!r} vs {bus_arn!r}"
    assert _physical_id(cfn, stack) == first, "the archive's physical id is not its ArchiveName"
    original = events.describe_archive(ArchiveName=first)
    assert re.match(_ARN.format(kind="archive", name=re.escape(first)), original["ArchiveArn"]), (
        f"archive Arn {original['ArchiveArn']!r} is not an archive ARN of {first!r}"
    )
    assert original["ArchiveArn"] == outputs["StoreArn"], (
        f"GetAtt Arn {outputs['StoreArn']!r} differs from DescribeArchive {original['ArchiveArn']!r}"
    )
    assert original["EventSourceArn"] == bus_arn, (
        f"archive source {original['EventSourceArn']!r}, expected the stack's bus"
    )

    change_set = f"{base}-rename"
    cfn.create_change_set(
        StackName=stack,
        ChangeSetName=change_set,
        ChangeSetType="UPDATE",
        TemplateBody=body,
        Parameters=_params(bus, second),
    )
    cs = _change_set_ready(cfn, stack, change_set, deadline)
    assert cs["Status"] == "CREATE_COMPLETE", f"change set ended {cs['Status']!r}"
    changes = [
        (c["ResourceChange"]["LogicalResourceId"], c["ResourceChange"]["Action"],
         c["ResourceChange"].get("Replacement"))
        for c in cs["Changes"]
    ]
    assert changes == [("Store", "Modify", "True")], (
        f"renaming the archive should plan one replacing Modify of Store, got {changes!r}"
    )
    details = [
        (d["Target"].get("Name"), d["Target"].get("RequiresRecreation"))
        for d in cs["Changes"][0]["ResourceChange"]["Details"]
    ]
    assert ("ArchiveName", "Always") in details, (
        f"ArchiveName should be a property that always recreates, details were {details!r}"
    )

    cfn.execute_change_set(StackName=stack, ChangeSetName=change_set)
    updated = _settle(cfn, stack, deadline)
    assert updated["StackStatus"] == "UPDATE_COMPLETE", (
        f"update ended in {updated['StackStatus']!r}"
    )
    assert _physical_id(cfn, stack) == second, "the archive's physical id did not move to the new name"
    new_outputs = {o["OutputKey"]: o["OutputValue"] for o in updated["Outputs"]}

    renamed = events.describe_archive(ArchiveName=second)
    assert re.match(_ARN.format(kind="archive", name=re.escape(second)), renamed["ArchiveArn"]), (
        f"archive Arn {renamed['ArchiveArn']!r} is not an archive ARN of {second!r}"
    )
    assert renamed["ArchiveArn"] == new_outputs["StoreArn"], (
        f"GetAtt Arn {new_outputs['StoreArn']!r} vs DescribeArchive {renamed['ArchiveArn']!r}"
    )
    assert renamed["ArchiveArn"] != original["ArchiveArn"], "the replacement kept the old ARN"
    assert renamed["EventSourceArn"] == bus_arn, (
        f"the replacement reads {renamed['EventSourceArn']!r}, expected the unchanged bus"
    )
    assert json.loads(renamed["EventPattern"]) == _FILTER, (
        f"the replacement's pattern is {renamed['EventPattern']!r}"
    )
    assert (renamed["RetentionDays"], renamed["Description"]) == (_KEEP_DAYS, _NOTE), (
        f"the replacement carries {renamed['RetentionDays']!r} days, {renamed['Description']!r}"
    )
    assert events.describe_event_bus(Name=bus)["Arn"] == bus_arn, "the bus changed with the archive"

    gone = _refusal(lambda: events.describe_archive(ArchiveName=first))
    code, message = gone
    assert (
        code == "ResourceNotFoundException"
        and message.startswith("Archive ")
        and message.endswith(" does not exist.")
        and first in message
    ), (
        f"the archive's old name should no longer resolve, got {gone!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
