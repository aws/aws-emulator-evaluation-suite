"""delegation-authority-guardrail-rejects-ns-to-route53-servers-not-hosting-the-subdomain."""
from __future__ import annotations

import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delegation-authority-guardrail-rejects-ns-to-route53-servers-not-hosting-the-subdomain"
GROUP = "change-guardrails"
SERVICES = ["route53"]


def _refused_with(call):
    """The (Code, Message) ``call`` fails with; a successful call is itself a failure."""
    try:
        reply = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"Route 53 applied a change it should have refused: {reply!r}")


def _new_zone(ctx, r53, apex):
    made = r53.create_hosted_zone(
        Name=apex, CallerReference=str(uuid.uuid4()),
        HostedZoneConfig={"Comment": "sim2real delegation authority check"},
    )
    zone_id = made["HostedZone"]["Id"].split("/")[-1]
    ctx.on_cleanup(lambda z=zone_id, a=apex: _purge_zone(r53, z, a))
    r53.get_waiter("resource_record_sets_changed").wait(
        Id=made["ChangeInfo"]["Id"], WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    return zone_id, made["DelegationSet"]["NameServers"]


def _sets_named(r53, zone_id, name):
    page = r53.list_resource_record_sets(HostedZoneId=zone_id, StartRecordName=name)
    return [s for s in page["ResourceRecordSets"] if s["Name"] == name]


def _purge_zone(r53, zone_id, apex):
    """Delete the zone's own records beyond the apex SOA and NS, then the zone."""
    try:
        extra = []
        for page in r53.get_paginator("list_resource_record_sets").paginate(HostedZoneId=zone_id):
            extra.extend(s for s in page["ResourceRecordSets"]
                         if not (s["Name"] == apex and s["Type"] in ("SOA", "NS")))
        if extra:
            r53.change_resource_record_sets(HostedZoneId=zone_id, ChangeBatch={"Changes": [
                {"Action": "DELETE", "ResourceRecordSet": s} for s in extra]})
        r53.delete_hosted_zone(Id=zone_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchHostedZone":
            raise


def _delegation(name, servers):
    return {"Action": "CREATE", "ResourceRecordSet": {
        "Name": name, "Type": "NS", "TTL": 300,
        "ResourceRecords": [{"Value": f"{ns}."} for ns in servers]}}


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A public zone refuses an NS record naming Route 53 name servers that host no zone for that
    subdomain, and accepts the same servers at the subdomain whose zone they do host.

    Reference: https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/hosted-zones-change-guardrails.html
    """
    r53 = ctx.client("route53")
    parent = f"{ctx.unique_name('sim2real-dauth')}.example.test."
    parent_id, _ = _new_zone(ctx, r53, parent)
    child = f"dev.{parent}"
    _, child_servers = _new_zone(ctx, r53, child)
    assert len(child_servers) == 4, f"the child zone was given {len(child_servers)} name servers, expected 4"

    stray = f"qa.{parent}"
    got = _refused_with(lambda: r53.change_resource_record_sets(
        HostedZoneId=parent_id, ChangeBatch={"Changes": [_delegation(stray, child_servers)]}))
    named = ", ".join(f"{ns}." for ns in child_servers)
    want = ("InvalidChangeBatch", (
        f"[RRSet with DNS name {stray}, type NS. NS_DELEGATION_AUTHORITY_CHECK: The NS record delegates "
        f"to Route 53 nameserver value(s) [{named}], one or more of which are not authoritative for this "
        "domain. Verify the delegation set and point the delegation at the Route 53 nameservers assigned "
        "to the child hosted zone.]"))
    assert got == want, f"delegating {stray} to another zone's servers gave {got!r}, expected {want!r}"
    assert _sets_named(r53, parent_id, stray) == [], "the refused delegation left a record set behind"

    ok = r53.change_resource_record_sets(
        HostedZoneId=parent_id, ChangeBatch={"Changes": [_delegation(child, child_servers)]})
    r53.get_waiter("resource_record_sets_changed").wait(
        Id=ok["ChangeInfo"]["Id"], WaiterConfig={"Delay": 2, "MaxAttempts": 90})
    listed = _sets_named(r53, parent_id, child)
    values = sorted(r["Value"] for s in listed if s["Type"] == "NS" for r in s["ResourceRecords"])
    assert values == sorted(f"{ns}." for ns in child_servers), (
        f"the delegation to {child} holds {len(values)} values, not the child zone's 4 name servers")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
