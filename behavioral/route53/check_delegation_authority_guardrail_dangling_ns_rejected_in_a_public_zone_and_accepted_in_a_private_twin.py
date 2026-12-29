"""delegation-authority-guardrail-dangling-ns-rejected-in-a-public-zone-and-accepted-in-a-private-twin."""
from __future__ import annotations

import re
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delegation-authority-guardrail-dangling-ns-rejected-in-a-public-zone-and-accepted-in-a-private-twin"
GROUP = "change-guardrails"
SERVICES = ["route53"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the ClientError ``call`` raises; an accepted call fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the change batch was expected to be refused but was accepted: {answer!r}")


def _record_sets(r53, zone_id: str) -> dict[tuple[str, str], list[str]]:
    """Every record set of the zone as {(name, type): sorted values}, read across all pages."""
    found: dict[tuple[str, str], list[str]] = {}
    for page in r53.get_paginator("list_resource_record_sets").paginate(HostedZoneId=zone_id):
        for rrset in page["ResourceRecordSets"]:
            found[(rrset["Name"], rrset["Type"])] = sorted(
                v["Value"] for v in rrset.get("ResourceRecords", []))
    return found


def _empty_and_delete(r53, zone_id: str, apex: str) -> None:
    """Remove the records the check added, then the zone itself."""
    extra = []
    for page in r53.get_paginator("list_resource_record_sets").paginate(HostedZoneId=zone_id):
        for rrset in page["ResourceRecordSets"]:
            if rrset["Name"] == apex and rrset["Type"] in ("NS", "SOA"):
                continue
            extra.append({"Action": "DELETE", "ResourceRecordSet": rrset})
    if extra:
        r53.change_resource_record_sets(HostedZoneId=zone_id, ChangeBatch={"Changes": extra})
    r53.delete_hosted_zone(Id=zone_id)


def _zone(ctx, r53, apex: str, **extra) -> dict:
    """Create a hosted zone for ``apex`` and register its removal at once."""
    made = r53.create_hosted_zone(Name=apex, CallerReference=str(uuid.uuid4()), **extra)
    zone_id = made["HostedZone"]["Id"]
    ctx.on_cleanup(_teardown(lambda z=zone_id, a=apex: _empty_and_delete(r53, z, a), "NoSuchHostedZone"))
    assert re.fullmatch(r"/hostedzone/[A-Z0-9]+", zone_id), f"the zone for {apex} has id {zone_id!r}"
    r53.change_tags_for_resource(ResourceType="hostedzone", ResourceId=zone_id.rsplit("/", 1)[-1],
                                 AddTags=[{"Key": "sim2real", "Value": CHECK}])
    return made


def _servers(made: dict, apex: str) -> list[str]:
    """The four name servers a new public zone is given, each a host name."""
    servers = made["DelegationSet"]["NameServers"]
    assert len(servers) == 4, f"the zone for {apex} was given {len(servers)} name servers, expected 4"
    odd = [s for s in servers if not re.fullmatch(r"[a-z0-9-]+(\.[a-z0-9-]+)+", s)]
    assert not odd, f"the zone for {apex} was given {len(odd)} name server(s) that are not host names"
    return servers


def _change(r53, zone_id: str, changes: list[dict]) -> None:
    sent = r53.change_resource_record_sets(HostedZoneId=zone_id, ChangeBatch={"Changes": changes})
    r53.get_waiter("resource_record_sets_changed").wait(
        Id=sent["ChangeInfo"]["Id"], WaiterConfig={"Delay": 2, "MaxAttempts": 90})


def _delegate(name: str, servers: list[str]) -> dict:
    return {"Action": "CREATE", "ResourceRecordSet": {
        "Name": name, "Type": "NS", "TTL": 300,
        "ResourceRecords": [{"Value": f"{s}."} for s in servers]}}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An NS record naming Route 53 servers that host no zone for the subdomain is refused in a
    public zone that accepts a delegation to the child zone's own servers, while the identical
    dangling change in a private zone of the same name is applied.

    Reference: https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/hosted-zones-change-guardrails.html
    """
    r53 = ctx.client("route53")
    ec2 = ctx.client("ec2")
    label = ctx.unique_name("sim2real-dauth").lower()
    apex = f"{label}.example.net."

    vpc_id = ec2.create_vpc(CidrBlock="10.61.0.0/16", TagSpecifications=[{
        "ResourceType": "vpc", "Tags": [{"Key": "Name", "Value": label}, {"Key": "sim2real", "Value": CHECK}]}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda v=vpc_id: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]+", vpc_id), f"the new VPC has id {vpc_id!r}"
    ec2.modify_vpc_attribute(VpcId=vpc_id, EnableDnsHostnames={"Value": True})

    donor_apex = f"donor-{label}.example.net."
    servers = _servers(_zone(ctx, r53, donor_apex), donor_apex)

    public_id = _zone(ctx, r53, apex)["HostedZone"]["Id"]
    private = _zone(ctx, r53, apex, HostedZoneConfig={"PrivateZone": True},
                    VPC={"VPCRegion": ctx.region, "VPCId": vpc_id})
    private_id = private["HostedZone"]["Id"]
    assert private["HostedZone"]["Config"]["PrivateZone"] is True, (
        f"the zone created with a VPC reports PrivateZone {private['HostedZone']['Config']!r}")

    branch = f"qa.{apex}"
    batch = {"Changes": [_delegate(branch, servers)]}

    got = _refusal(lambda: r53.change_resource_record_sets(HostedZoneId=public_id, ChangeBatch=batch))
    named = ", ".join(f"{s}." for s in servers)
    want = ("InvalidChangeBatch", (
        f"[RRSet with DNS name {branch}, type NS. NS_DELEGATION_AUTHORITY_CHECK: The NS record delegates "
        f"to Route 53 nameserver value(s) [{named}], one or more of which are not authoritative for this "
        "domain. Verify the delegation set and point the delegation at the Route 53 nameservers assigned "
        "to the child hosted zone.]"))
    assert got == want, f"the public zone answered the dangling delegation with {got!r}, expected {want!r}"
    public_sets = _record_sets(r53, public_id)
    assert (branch, "NS") not in public_sets, (
        f"the refused delegation is listed in the public zone: {sorted(public_sets)!r}")

    _change(r53, private_id, batch["Changes"])
    private_sets = _record_sets(r53, private_id)
    assert private_sets.get((branch, "NS")) == sorted(f"{s}." for s in servers), (
        f"the private zone holds {private_sets.get((branch, 'NS'))!r} at {branch} NS, "
        "not the four donor name servers it was sent")
    assert (branch, "NS") not in _record_sets(r53, public_id), (
        "the change to the private zone appeared in the public zone of the same name")

    # The public zone accepts a delegation to the servers of a zone that does host the subdomain.
    child_servers = _servers(_zone(ctx, r53, branch), branch)
    _change(r53, public_id, [_delegate(branch, child_servers)])
    held = _record_sets(r53, public_id).get((branch, "NS"))
    assert held == sorted(f"{s}." for s in child_servers), (
        f"the public zone holds {held!r} at {branch} NS, not the child zone's four name servers")
    _change(r53, public_id, [{**_delegate(branch, child_servers), "Action": "DELETE"}])
    assert (branch, "NS") not in _record_sets(r53, public_id), (
        "the deleted delegation to the child zone is still listed in the public zone")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
