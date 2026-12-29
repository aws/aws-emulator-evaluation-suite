"""dangling-ns-upsert-after-its-child-zone-is-deleted-rejected-while-its-delete-is-accepted."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "dangling-ns-upsert-after-its-child-zone-is-deleted-rejected-while-its-delete-is-accepted"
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


def _strip_and_drop(r53, zone_id: str, apex: str) -> None:
    """Delete every record set beyond the apex NS and SOA, then the zone."""
    added = [
        {"Action": "DELETE", "ResourceRecordSet": rrset}
        for page in r53.get_paginator("list_resource_record_sets").paginate(HostedZoneId=zone_id)
        for rrset in page["ResourceRecordSets"]
        if not (rrset["Name"] == apex and rrset["Type"] in ("NS", "SOA"))
    ]
    if added:
        r53.change_resource_record_sets(HostedZoneId=zone_id, ChangeBatch={"Changes": added})
    r53.delete_hosted_zone(Id=zone_id)


def _new_zone(ctx, r53, apex: str) -> tuple[str, list[str]]:
    """A public zone for ``apex`` with its removal registered; returns its id and name servers."""
    made = r53.create_hosted_zone(Name=apex, CallerReference=str(uuid.uuid4()))
    zone_id = made["HostedZone"]["Id"]
    ctx.on_cleanup(_teardown(lambda z=zone_id, a=apex: _strip_and_drop(r53, z, a), "NoSuchHostedZone"))
    assert re.fullmatch(r"/hostedzone/[A-Z0-9]+", zone_id), f"the zone for {apex} has id {zone_id!r}"
    r53.change_tags_for_resource(ResourceType="hostedzone", ResourceId=zone_id.rsplit("/", 1)[-1],
                                 AddTags=[{"Key": "sim2real", "Value": CHECK}])
    servers = made["DelegationSet"]["NameServers"]
    odd = [s for s in servers if not re.fullmatch(r"[a-z0-9-]+(\.[a-z0-9-]+)+", s)]
    assert not odd, f"the zone for {apex} was given {len(odd)} name server(s) that are not host names"
    return zone_id, servers


def _ns_change(action: str, name: str, servers: list[str], ttl: int) -> dict:
    return {"Action": action, "ResourceRecordSet": {
        "Name": name, "Type": "NS", "TTL": ttl,
        "ResourceRecords": [{"Value": f"{s}."} for s in servers]}}


def _apply(r53, zone_id: str, changes: list[dict]) -> None:
    sent = r53.change_resource_record_sets(HostedZoneId=zone_id, ChangeBatch={"Changes": changes})
    r53.get_waiter("resource_record_sets_changed").wait(
        Id=sent["ChangeInfo"]["Id"], WaiterConfig={"Delay": 2, "MaxAttempts": 90})


def _ns_at(r53, zone_id: str, name: str) -> list[tuple[int, list[str]]]:
    """The NS record sets listed at exactly ``name``, as (TTL, sorted values)."""
    out = []
    for page in r53.get_paginator("list_resource_record_sets").paginate(
            HostedZoneId=zone_id, StartRecordName=name, StartRecordType="NS"):
        for rrset in page["ResourceRecordSets"]:
            if rrset["Name"] == name and rrset["Type"] == "NS":
                out.append((rrset["TTL"], sorted(v["Value"] for v in rrset["ResourceRecords"])))
        if page["ResourceRecordSets"] and page["ResourceRecordSets"][-1]["Name"] != name:
            break
    return out


def _zone_gone(r53, zone_id: str, budget_s: float) -> None:
    """Poll GetHostedZone until it answers NoSuchHostedZone."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            r53.get_hosted_zone(Id=zone_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NoSuchHostedZone":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"the deleted child zone was still readable after {budget_s:.0f} s")
        time.sleep(2)


def _refused(call) -> tuple[str, str]:
    """(code, message) of the ClientError ``call`` raises; an accepted call fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the change batch was expected to be refused but was accepted: {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Once the child zone an NS record names is deleted, an UPSERT of that delegation is refused
    as dangling and the record keeps its TTL, while deleting the delegation is still accepted.

    Reference: https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/hosted-zones-change-guardrails.html
    """
    r53 = ctx.client("route53")
    label = ctx.unique_name("sim2real-dangle").lower()
    parent = f"{label}.example.net."
    child = f"eu.{parent}"
    parent_id, _ = _new_zone(ctx, r53, parent)
    child_id, servers = _new_zone(ctx, r53, child)
    assert len(servers) == 4, f"the child zone was given {len(servers)} name servers, expected 4"
    values = sorted(f"{s}." for s in servers)

    # The delegation is accepted while the child zone exists.
    _apply(r53, parent_id, [_ns_change("CREATE", child, servers, 300)])
    listed = _ns_at(r53, parent_id, child)
    assert listed == [(300, values)], (
        f"the delegation listed as {listed!r}, expected TTL 300 and the child servers")

    r53.delete_hosted_zone(Id=child_id)
    left = ctx.time_left()
    _zone_gone(r53, child_id, 120.0 if left is None else max(5.0, min(120.0, left - 60)))

    got = _refused(lambda: r53.change_resource_record_sets(
        HostedZoneId=parent_id, ChangeBatch={"Changes": [_ns_change("UPSERT", child, servers, 900)]}))
    named = ", ".join(f"{s}." for s in servers)
    want = ("InvalidChangeBatch", (
        f"[RRSet with DNS name {child}, type NS. NS_DELEGATION_AUTHORITY_CHECK: The NS record delegates "
        f"to Route 53 nameserver value(s) [{named}], one or more of which are not authoritative for this "
        "domain. Verify the delegation set and point the delegation at the Route 53 nameservers assigned "
        "to the child hosted zone.]"))
    assert got == want, f"the UPSERT of the dangling delegation was answered {got!r}, expected {want!r}"
    kept = _ns_at(r53, parent_id, child)
    assert kept == [(300, values)], f"after the refused UPSERT the delegation lists as {kept!r}"

    _apply(r53, parent_id, [_ns_change("DELETE", child, servers, 300)])
    remaining = _ns_at(r53, parent_id, child)
    assert remaining == [], f"after its DELETE the dangling delegation still lists as {remaining!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
