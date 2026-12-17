"""always-on-ns-guardrails-refuse-disable-and-keep-rejecting-malformed-ns."""
from __future__ import annotations

import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "always-on-ns-guardrails-refuse-disable-and-keep-rejecting-malformed-ns"
GROUP = "change-guardrails"
SERVICES = ["route53"]

_ALWAYS_ON = ("NS_FORMAT_CHECK", "NS_DELEGATION_AUTHORITY_CHECK")


def _refusal(call):
    """(Code, Message) of the error ``call`` raises; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"Route 53 accepted a request it should refuse: {answer!r}")


def _guardrail_states(r53, zone_id):
    zone = r53.get_hosted_zone(Id=zone_id)["HostedZone"]
    rails = zone["Features"]["ChangeGuardrails"]
    return {g["Name"]: g["Status"] for g in rails}


def _settle(r53, change_id):
    r53.get_waiter("resource_record_sets_changed").wait(
        Id=change_id, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _empty_and_delete_zone(r53, zone_id, apex):
    """Remove every record but the apex SOA and NS, then the zone; a gone zone is fine."""
    try:
        sets = []
        for page in r53.get_paginator("list_resource_record_sets").paginate(HostedZoneId=zone_id):
            sets.extend(page["ResourceRecordSets"])
        extra = [s for s in sets if not (s["Name"] == apex and s["Type"] in ("SOA", "NS"))]
        if extra:
            r53.change_resource_record_sets(
                HostedZoneId=zone_id,
                ChangeBatch={"Changes": [{"Action": "DELETE", "ResourceRecordSet": s} for s in extra]},
            )
        r53.delete_hosted_zone(Id=zone_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchHostedZone":
            raise


def _ns_change(name, value):
    return {"Action": "CREATE", "ResourceRecordSet": {
        "Name": name, "Type": "NS", "TTL": 300, "ResourceRecords": [{"Value": value}]}}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """NS_FORMAT_CHECK and NS_DELEGATION_AUTHORITY_CHECK cannot be turned off: a request that tries is
    refused whole, leaves every guardrail as it was, and a malformed Route 53 NS value is still refused.

    Reference: https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/hosted-zones-change-guardrails.html
    """
    r53 = ctx.client("route53")
    apex = f"{ctx.unique_name('sim2real-nsgr')}.example.test."
    created = r53.create_hosted_zone(
        Name=apex, CallerReference=str(uuid.uuid4()),
        HostedZoneConfig={"Comment": "sim2real always-on guardrail check"},
    )
    zone_id = created["HostedZone"]["Id"].split("/")[-1]
    ctx.on_cleanup(lambda z=zone_id, a=apex: _empty_and_delete_zone(r53, z, a))
    _settle(r53, created["ChangeInfo"]["Id"])

    start = _guardrail_states(r53, zone_id)
    for name in _ALWAYS_ON:
        assert start.get(name) == "ENABLED", f"{name} on a new zone is {start.get(name)!r}, expected ENABLED"
    assert start.get("NS_OCCLUSION_CHECK") == "DISABLED", f"guardrails on a new zone: {start!r}"

    # Legal neighbour: an optional guardrail can be turned on and off again.
    r53.update_hosted_zone_features(
        HostedZoneId=zone_id,
        ChangeGuardrails=[{"Name": "NS_OCCLUSION_CHECK", "Status": "ENABLED"}],
    )
    toggled = _guardrail_states(r53, zone_id)
    assert toggled.get("NS_OCCLUSION_CHECK") == "ENABLED", f"after enabling occlusion check: {toggled!r}"
    r53.update_hosted_zone_features(
        HostedZoneId=zone_id,
        ChangeGuardrails=[{"Name": "NS_OCCLUSION_CHECK", "Status": "DISABLED"}],
    )
    restored = _guardrail_states(r53, zone_id)
    assert restored == start, f"guardrails after toggling occlusion back {restored!r}, expected {start!r}"

    for name in _ALWAYS_ON:
        got = _refusal(lambda n=name: r53.update_hosted_zone_features(
            HostedZoneId=zone_id, ChangeGuardrails=[{"Name": n, "Status": "DISABLED"}]))
        want = ("InvalidInput", f"Invalid features for hosted zone {zone_id}: {name} is managed by "
                "Route 53 and cannot be enabled or disabled for a hosted zone")
        assert got == want, f"turning off {name} gave {got!r}, expected {want!r}"

    # One allowed entry beside one forbidden entry: the whole request is refused.
    got = _refusal(lambda: r53.update_hosted_zone_features(
        HostedZoneId=zone_id,
        ChangeGuardrails=[
            {"Name": "NS_OCCLUSION_CHECK", "Status": "ENABLED"},
            {"Name": "NS_DELEGATION_AUTHORITY_CHECK", "Status": "DISABLED"},
        ]))
    want = ("InvalidInput", f"Invalid features for hosted zone {zone_id}: NS_DELEGATION_AUTHORITY_CHECK "
            "is managed by Route 53 and cannot be enabled or disabled for a hosted zone")
    assert got == want, f"a mixed guardrail request gave {got!r}, expected {want!r}"
    after = _guardrail_states(r53, zone_id)
    assert after == start, f"guardrails after the refused requests {after!r}, expected unchanged {start!r}"

    # The format guardrail still runs on record changes: an extra label after a Route 53 name server.
    sub = f"dev.{apex}"
    bad = "ns-1234.awsdns-56.org.example.com."
    got = _refusal(lambda: r53.change_resource_record_sets(
        HostedZoneId=zone_id,
        ChangeBatch={"Changes": [_ns_change(sub, bad)]}))
    want = ("InvalidChangeBatch", (
        f"[RRSet with DNS name {sub}, type NS. NS_FORMAT_CHECK: The NS record value '{bad}' looks like "
        "a Route 53 nameserver name with a format error. Valid formats: "
        "ns-{num}.{awsdns|awsdns-cn|awsdns-eusc|awsdns-us-gov}-{num}.{biz|cn|co.uk|com|de|eu|fr|net|nl|org|us}. "
        "Resubmit with a Route 53 nameserver in the valid format.]"))
    assert got == want, f"a malformed Route 53 NS value gave {got!r}, expected {want!r}"

    listed = r53.list_resource_record_sets(HostedZoneId=zone_id, StartRecordName=sub, StartRecordType="NS")
    stray = [s for s in listed["ResourceRecordSets"] if s["Name"] == sub]
    assert stray == [], f"the refused NS change left records at {sub}: {stray!r}"

    # A delegation to a name server outside Route 53 passes both always-on guardrails.
    ok = r53.change_resource_record_sets(
        HostedZoneId=zone_id, ChangeBatch={"Changes": [_ns_change(sub, "ns1.example.net.")]})
    _settle(r53, ok["ChangeInfo"]["Id"])
    listed = r53.list_resource_record_sets(HostedZoneId=zone_id, StartRecordName=sub, StartRecordType="NS")
    values = [r["Value"] for s in listed["ResourceRecordSets"] if s["Name"] == sub and s["Type"] == "NS"
              for r in s["ResourceRecords"]]
    assert values == ["ns1.example.net."], f"NS values at {sub}: {values!r}, expected the one created"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
