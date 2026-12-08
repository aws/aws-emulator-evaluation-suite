"""cfn-route53-recordset-hostedzoneid-change-into-a-zone-holding-the-record-rejected."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "cfn-route53-recordset-hostedzoneid-change-into-a-zone-holding-the-record-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "route53"]

_SETTLED = {
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "UPDATE_COMPLETE", "UPDATE_FAILED", "UPDATE_ROLLBACK_COMPLETE", "UPDATE_ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED",
}


def _budget(ctx, default_s: float) -> float:
    """Seconds a wait may take: the runner's remaining time when it has one, else ``default_s``."""
    left = ctx.time_left()
    if left is None:
        return default_s
    return max(30.0, min(default_s, left - 60.0))


def _settle(cfn, stack_id: str, budget_s: float) -> str:
    """Poll the stack by id until its status is settled; raise if it is not within ``budget_s``."""
    deadline = time.monotonic() + budget_s
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in _SETTLED:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {status!r} after {budget_s:.0f}s")
        time.sleep(2)


def _drop_stack(cfn, stack_id: str) -> None:
    """Delete the stack and require DELETE_COMPLETE; a stack already deleted is left alone."""
    if _settle(cfn, stack_id, 600) == "DELETE_COMPLETE":
        return
    cfn.delete_stack(StackName=stack_id)
    final = _settle(cfn, stack_id, 600)
    if final != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {final!r}")


def _body(zone_name: str, record_name: str, home: str) -> str:
    zone = {"Type": "AWS::Route53::HostedZone", "Properties": {"Name": zone_name}}
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "East": zone,
            "West": zone,
            "Entry": {
                "Type": "AWS::Route53::RecordSet",
                "Properties": {
                    "HostedZoneId": {"Ref": home}, "Name": record_name, "Type": "TXT",
                    "TTL": "60", "ResourceRecords": ['"moved-by-template"'],
                },
            },
        },
        "Outputs": {"East": {"Value": {"Ref": "East"}}, "West": {"Value": {"Ref": "West"}}},
    })


def _outputs(cfn, stack_id: str) -> dict:
    outs = cfn.describe_stacks(StackName=stack_id)["Stacks"][0].get("Outputs", [])
    return {o["OutputKey"]: o["OutputValue"] for o in outs}


def _txt(r53, zone_id: str, record_name: str) -> list[list[str]]:
    """The value lists of every TXT record named ``record_name`` in the zone, across all pages."""
    found, start = [], {"StartRecordName": record_name, "StartRecordType": "TXT"}
    while True:
        page = r53.list_resource_record_sets(HostedZoneId=zone_id, **start)
        for rr in page["ResourceRecordSets"]:
            if rr["Name"] == record_name and rr["Type"] == "TXT":
                found.append([v["Value"] for v in rr["ResourceRecords"]])
        if not page["IsTruncated"] or page["NextRecordName"] != record_name:
            return found
        start = {"StartRecordName": page["NextRecordName"],
                 "StartRecordType": page["NextRecordType"]}


def _remove_txt(r53, zone_id: str, record_name: str) -> None:
    """Delete the TXT record ``record_name`` from the zone when it is there, by its live values."""
    page = r53.list_resource_record_sets(
        HostedZoneId=zone_id, StartRecordName=record_name, StartRecordType="TXT", MaxItems="1")
    for rr in page["ResourceRecordSets"]:
        if rr["Name"] == record_name and rr["Type"] == "TXT":
            r53.change_resource_record_sets(
                HostedZoneId=zone_id,
                ChangeBatch={"Changes": [{"Action": "DELETE", "ResourceRecordSet": rr}]},
            )



def _entry_statuses(cfn, stack_id: str) -> list[str]:
    """The Entry resource's statuses, oldest first, across every event page."""
    events = [e for page in cfn.get_paginator("describe_stack_events").paginate(
        StackName=stack_id) for e in page["StackEvents"] if e["LogicalResourceId"] == "Entry"]
    return [e["ResourceStatus"] for e in reversed(events)]


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Moving an AWS::Route53::RecordSet by HostedZoneId into a zone that already holds that name
    and type is refused and rolled back, leaving both records; once the copy is gone it succeeds.
    """
    cfn = ctx.client("cloudformation")
    r53 = ctx.client("route53")
    zone_name = f"{ctx.unique_name('sim2real-xsvc-rsdup-')}.test."
    record_name = f"entry.{zone_name}"

    stack_name = ctx.unique_name("sim2real-xsvc-rsdup-")
    stack_id = cfn.create_stack(
        StackName=stack_name, TemplateBody=_body(zone_name, record_name, "East"),
        Tags=[{"Key": "sim2real", "Value": stack_name}],
    )["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _drop_stack(cfn, sid))
    assert stack_id.startswith("arn:aws") and ":stack/" in stack_id, f"StackId shape: {stack_id!r}"

    created = _settle(cfn, stack_id, _budget(ctx, 600))
    assert created == "CREATE_COMPLETE", f"stack create ended {created!r}"
    zones = _outputs(cfn, stack_id)
    east, west = zones.get("East", ""), zones.get("West", "")
    for zid in (east, west):
        assert zid.startswith("Z") and zid.isalnum(), f"zone id shape: {zid!r}"
    assert east != west, "the two zones share one id"
    # Records outside the stack's tracking would block each zone's delete.
    ctx.on_cleanup(lambda zid=east: _remove_txt(r53, zid, record_name))
    ctx.on_cleanup(lambda zid=west: _remove_txt(r53, zid, record_name))

    outside = {"Name": record_name, "Type": "TXT", "TTL": 60,
               "ResourceRecords": [{"Value": '"placed-outside-the-stack"'}]}
    change = r53.change_resource_record_sets(
        HostedZoneId=west,
        ChangeBatch={"Changes": [{"Action": "CREATE", "ResourceRecordSet": outside}]},
    )["ChangeInfo"]
    assert change["Id"].startswith("/change/") and change["Status"] in ("PENDING", "INSYNC"), (
        f"ChangeInfo {change!r}"
    )
    assert _txt(r53, west, record_name) == [['"placed-outside-the-stack"']], "West copy missing"

    cfn.update_stack(StackName=stack_id, TemplateBody=_body(zone_name, record_name, "West"))
    refused = _settle(cfn, stack_id, _budget(ctx, 600))
    assert refused == "UPDATE_ROLLBACK_COMPLETE", f"the conflicting move ended {refused!r}"
    assert "UPDATE_FAILED" in _entry_statuses(cfn, stack_id), (
        f"the record never failed its update: {_entry_statuses(cfn, stack_id)!r}"
    )
    in_east = _txt(r53, east, record_name)
    assert in_east == [['"moved-by-template"']], f"East holds {in_east!r} after the rollback"
    in_west = _txt(r53, west, record_name)
    assert in_west == [['"placed-outside-the-stack"']], f"West holds {in_west!r} after the rollback"

    _remove_txt(r53, west, record_name)
    assert _txt(r53, west, record_name) == [], "the West copy survived its delete"
    cfn.update_stack(StackName=stack_id, TemplateBody=_body(zone_name, record_name, "West"))
    retried = _settle(cfn, stack_id, _budget(ctx, 600))
    assert retried == "UPDATE_COMPLETE", f"the same move into an empty West ended {retried!r}"
    in_west = _txt(r53, west, record_name)
    assert in_west == [['"moved-by-template"']], f"West holds {in_west!r} after the retried move"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
