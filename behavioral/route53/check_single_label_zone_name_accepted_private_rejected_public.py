"""single-label-zone-name-accepted-private-rejected-public."""

from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "single-label-zone-name-accepted-private-rejected-public"
GROUP = "private-zone"
SERVICES = ["route53"]

_ZONE_ID = re.compile(r"^/hostedzone/Z[A-Z0-9]{1,31}$")
_CHANGE_ID = re.compile(r"^/change/C[A-Z0-9]{1,31}$")
_RECORD_IP = "10.0.0.10"
# run-specific parts of an error message, masked so the template is graded exactly
_MASKS = ((re.compile(r"\bone-label-[0-9a-f]{12}\b"), "<label>"),
          (re.compile(r"\bZ[A-Z0-9]{1,31}\b"), "<zone-id>"))


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes mean the resource is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """(code, message, HTTP status) of the refusal ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"], exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _template(message):
    """The message with each run-specific label and zone id replaced by its placeholder."""
    for pattern, placeholder in _MASKS:
        message = pattern.sub(placeholder, message)
    return message


def _records(r53, zone_id):
    """Every (Name, Type) the zone holds, following the listing's pages."""
    out = set()
    kwargs = {"HostedZoneId": zone_id}
    while True:
        page = r53.list_resource_record_sets(**kwargs)
        out.update((r["Name"], r["Type"]) for r in page["ResourceRecordSets"])
        if not page["IsTruncated"]:
            return out
        kwargs["StartRecordName"] = page["NextRecordName"]
        kwargs["StartRecordType"] = page["NextRecordType"]


def _zones_in_vpc(r53, vpc_id, region):
    """Hosted zone id -> name for every zone associated with the VPC."""
    out = {}
    kwargs = {"VPCId": vpc_id, "VPCRegion": region}
    while True:
        page = r53.list_hosted_zones_by_vpc(**kwargs)
        for summary in page["HostedZoneSummaries"]:
            out[summary["HostedZoneId"]] = summary["Name"]
        if not page.get("NextToken"):
            return out
        kwargs["NextToken"] = page["NextToken"]


def _wait_insync(ctx, r53, change_id):
    """Poll GetChange until the change is INSYNC, bounded by the check's remaining time."""
    left = ctx.time_left()
    deadline = time.monotonic() + max(30.0, (left if left is not None else 300.0) - 30.0)
    while True:
        status = r53.get_change(Id=change_id)["ChangeInfo"]["Status"]
        if status == "INSYNC":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"change never reached INSYNC; last status {status!r}")
        time.sleep(2)


def _record_change(action, name):
    return {"Changes": [{"Action": action, "ResourceRecordSet": {
        "Name": name, "Type": "A", "TTL": 60, "ResourceRecords": [{"Value": _RECORD_IP}],
    }}]}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A single-label name is accepted for a private zone, which then holds names under it,
    but the same name as a public zone is refused with InvalidDomainName (400).
    """
    ec2 = ctx.client("ec2")
    r53 = ctx.client("route53")

    vpc_id = ec2.create_vpc(
        CidrBlock="10.0.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": [
            {"Key": "Name", "Value": ctx.unique_name("one-label-")},
        ]}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc_id), f"VpcId has shape {vpc_id!r}"
    # a private zone resolves only in a VPC with both DNS attributes on
    ec2.modify_vpc_attribute(VpcId=vpc_id, EnableDnsSupport={"Value": True})
    ec2.modify_vpc_attribute(VpcId=vpc_id, EnableDnsHostnames={"Value": True})

    # one label, no dot: the name is not under any parent domain
    label = ctx.unique_name("one-label-")
    assert "." not in label, f"label {label!r} is not a single label"
    fqdn = f"{label}."

    created = r53.create_hosted_zone(
        Name=label,
        CallerReference=str(uuid.uuid4()),
        VPC={"VPCId": vpc_id, "VPCRegion": ctx.region},
    )
    zone_id = created["HostedZone"]["Id"]
    ctx.on_cleanup(_teardown(lambda: r53.delete_hosted_zone(Id=zone_id), "NoSuchHostedZone"))
    assert _ZONE_ID.fullmatch(zone_id), f"hosted zone Id has shape {zone_id!r}"
    assert created["ResponseMetadata"]["HTTPStatusCode"] == 201, (
        f"CreateHostedZone answered {created['ResponseMetadata']['HTTPStatusCode']!r}, not 201"
    )
    assert created["HostedZone"]["Name"] == fqdn, (
        f"zone Name {created['HostedZone']['Name']!r}, expected the label with a trailing dot"
    )
    assert created["HostedZone"]["Config"]["PrivateZone"] is True, created["HostedZone"]["Config"]
    assert created["VPC"] == {"VPCId": vpc_id, "VPCRegion": ctx.region}, (
        f"response VPC {created['VPC']!r} is not the VPC the request named"
    )

    got = r53.get_hosted_zone(Id=zone_id)
    assert got["HostedZone"]["Name"] == fqdn, f"GetHostedZone Name {got['HostedZone']['Name']!r}"
    assert got["HostedZone"]["Config"]["PrivateZone"] is True, got["HostedZone"]["Config"]
    assert got["VPCs"] == [{"VPCId": vpc_id, "VPCRegion": ctx.region}], (
        f"GetHostedZone VPCs {got['VPCs']!r}, expected only the VPC the zone was created with"
    )
    assert _records(r53, zone_id) == {(fqdn, "NS"), (fqdn, "SOA")}, (
        f"a new zone holds {sorted(_records(r53, zone_id))!r}, expected its NS and SOA at the apex"
    )
    in_vpc = _zones_in_vpc(r53, vpc_id, ctx.region)
    assert in_vpc == {zone_id.split("/")[-1]: fqdn}, (
        f"ListHostedZonesByVPC for the zone's VPC returned {in_vpc!r}"
    )

    # a name under the single label is a valid record name in the zone
    host = f"www.{fqdn}"
    change = r53.change_resource_record_sets(
        HostedZoneId=zone_id, ChangeBatch=_record_change("CREATE", host)
    )["ChangeInfo"]["Id"]
    ctx.on_cleanup(_teardown(
        lambda: r53.change_resource_record_sets(
            HostedZoneId=zone_id, ChangeBatch=_record_change("DELETE", host)),
        "NoSuchHostedZone", "InvalidChangeBatch",
    ))
    assert _CHANGE_ID.fullmatch(change), f"change Id has shape {change!r}"
    _wait_insync(ctx, r53, change)
    page = r53.list_resource_record_sets(
        HostedZoneId=zone_id, StartRecordName=host, StartRecordType="A", MaxItems="1"
    )["ResourceRecordSets"]
    assert [(r["Name"], r["Type"], r["ResourceRecords"]) for r in page] == [
        (host, "A", [{"Value": _RECORD_IP}])
    ], f"the record under the label reads back as {page!r}"

    # the same single label as a public zone is a top-level domain, which AWS reserves
    code, message, status = _refusal(
        lambda: r53.create_hosted_zone(Name=label, CallerReference=str(uuid.uuid4()))
    )
    assert label in message, f"the refusal message {message!r} does not echo the name sent"
    assert (code, _template(message)) == ("InvalidDomainName", "<label> is reserved by AWS!"), (
        f"a public zone named by a single label was refused with {(code, message)!r}"
    )
    assert status == 400, f"the refusal carried HTTP status {status!r}, not 400"
    listed = r53.list_hosted_zones_by_name(DNSName=label, MaxItems="10")["HostedZones"]
    named = [(z["Id"], z["Config"]["PrivateZone"]) for z in listed if z["Name"] == fqdn]
    assert named == [(zone_id, True)], (
        f"zones named {fqdn!r} after the refusal: {named!r}; expected only the private zone"
    )

    # delete the record and the zone, then prove the zone is gone
    r53.change_resource_record_sets(HostedZoneId=zone_id, ChangeBatch=_record_change("DELETE", host))
    r53.delete_hosted_zone(Id=zone_id)
    code, message, status = _refusal(lambda: r53.get_hosted_zone(Id=zone_id))
    assert zone_id.split("/")[-1] in message, f"the not-found message {message!r} lacks the id"
    assert (code, _template(message)) == (
        "NoSuchHostedZone", "No hosted zone found with ID: <zone-id>"
    ), f"reading the deleted zone gave {(code, message)!r}"
    assert status == 404, f"reading the deleted zone carried HTTP status {status!r}, not 404"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
