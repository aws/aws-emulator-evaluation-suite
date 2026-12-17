"""list-hosted-zones-entry-matches-get-hosted-zone-for-public-and-private-zones."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-hosted-zones-entry-matches-get-hosted-zone-for-public-and-private-zones"
GROUP = "hosted-zones"
SERVICES = ["route53"]

_FIELDS = ("CallerReference", "Config", "Features", "Id", "LinkedService", "Name",
           "ResourceRecordSetCount")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _settle(read, ok, what: str, budget_s: float = 120.0):
    """``read()`` until ``ok(value)``, reading first and pausing 2 s; raises with the last value."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last {value!r}")
        time.sleep(2.0)


def _listed(r53, zone_ids: set[str]) -> dict:
    """The ListHostedZones entries for ``zone_ids``, read across every page."""
    found = {}
    for page in r53.get_paginator("list_hosted_zones").paginate():
        for zone in page["HostedZones"]:
            if zone["Id"] in zone_ids:
                found[zone["Id"]] = zone
    return found


def _view(zone: dict) -> dict:
    """The fields both reads describe a zone by, absent ones kept as absent."""
    return {k: zone[k] for k in _FIELDS if k in zone}


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """For a public zone holding one added record and a private zone, the ListHostedZones entry
    equals GetHostedZone's HostedZone on every shared field, including the record count.
    Reference: https://docs.aws.amazon.com/Route53/latest/APIReference/API_ListHostedZones.html
    """
    r53 = ctx.client("route53")
    ec2 = ctx.client("ec2")

    vpc_id = ec2.create_vpc(
        CidrBlock="10.71.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": [
            {"Key": "sim2real", "Value": CHECK},
            {"Key": "Name", "Value": ctx.unique_name("sim2real-lzg-")}]}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda v=vpc_id: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    # a private zone needs DNS support and hostnames on its VPC
    ec2.modify_vpc_attribute(VpcId=vpc_id, EnableDnsSupport={"Value": True})
    ec2.modify_vpc_attribute(VpcId=vpc_id, EnableDnsHostnames={"Value": True})

    public_name = f"{ctx.unique_name('sim2real-lzgpub-')}.example.test."
    public_ref = ctx.unique_name("sim2real-lzgpub-ref-")
    public = r53.create_hosted_zone(
        Name=public_name, CallerReference=public_ref,
        HostedZoneConfig={"Comment": "sim2real public zone", "PrivateZone": False},
    )["HostedZone"]
    public_id = public["Id"]
    ctx.on_cleanup(_teardown(lambda z=public_id: r53.delete_hosted_zone(Id=z), "NoSuchHostedZone"))

    private_name = f"{ctx.unique_name('sim2real-lzgpriv-')}.example.test."
    private_ref = ctx.unique_name("sim2real-lzgpriv-ref-")
    private = r53.create_hosted_zone(
        Name=private_name, CallerReference=private_ref,
        HostedZoneConfig={"Comment": "sim2real private zone", "PrivateZone": True},
        VPC={"VPCRegion": ctx.region, "VPCId": vpc_id},
    )["HostedZone"]
    private_id = private["Id"]
    ctx.on_cleanup(_teardown(lambda z=private_id: r53.delete_hosted_zone(Id=z), "NoSuchHostedZone"))

    record = f"www.{public_name}"
    rrset = {"Name": record, "Type": "TXT", "TTL": 60,
             "ResourceRecords": [{"Value": '"sim2real list and get"'}]}
    change = r53.change_resource_record_sets(
        HostedZoneId=public_id,
        ChangeBatch={"Changes": [{"Action": "CREATE", "ResourceRecordSet": rrset}]},
    )["ChangeInfo"]
    ctx.on_cleanup(_teardown(lambda z=public_id, r=dict(rrset): r53.change_resource_record_sets(
        HostedZoneId=z, ChangeBatch={"Changes": [{"Action": "DELETE", "ResourceRecordSet": r}]}),
        "InvalidChangeBatch", "NoSuchHostedZone"))
    _settle(lambda: r53.get_change(Id=change["Id"])["ChangeInfo"]["Status"],
            lambda s: s == "INSYNC", "the record change to be INSYNC", 300.0)

    expected = {
        public_id: (public_ref, public_name, "sim2real public zone", False, 3),
        private_id: (private_ref, private_name, "sim2real private zone", True, 2),
    }
    for zone_id, (ref, name, comment, is_private, count) in expected.items():
        kind = "private" if is_private else "public"
        got = r53.get_hosted_zone(Id=zone_id)["HostedZone"]
        assert (got["CallerReference"], got["Name"]) == (ref, name), (
            f"GetHostedZone of the {kind} zone names {got['Name']!r}, expected {name!r}"
        )
        assert got["Config"].get("Comment") == comment, (
            f"GetHostedZone of the {kind} zone carries comment {got['Config'].get('Comment')!r}"
        )
        assert got["Config"]["PrivateZone"] is is_private, (
            f"GetHostedZone of the {kind} zone reports PrivateZone {got['Config']['PrivateZone']!r}"
        )
        assert got["ResourceRecordSetCount"] == count, (
            f"GetHostedZone of the {kind} zone counts {got['ResourceRecordSetCount']!r} record "
            f"sets, expected {count}"
        )
        assert "LinkedService" not in got, f"a zone created directly reports {got['LinkedService']!r}"

    # each entry is polled to agree with the read; a target consistent at once passes at once
    def _disagreements():
        listed = _listed(r53, set(expected))
        out = {}
        for zone_id in expected:
            want = _view(r53.get_hosted_zone(Id=zone_id)["HostedZone"])
            have = _view(listed[zone_id]) if zone_id in listed else None
            if have != want:
                out["private" if expected[zone_id][3] else "public"] = (have, want)
        return out

    left = _settle(_disagreements, lambda d: not d, "ListHostedZones to agree with GetHostedZone")
    assert left == {}, f"ListHostedZones and GetHostedZone disagree: {left!r}"



if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
