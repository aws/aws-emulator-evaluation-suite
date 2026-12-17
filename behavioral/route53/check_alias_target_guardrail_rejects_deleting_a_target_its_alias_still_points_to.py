"""alias-target-guardrail-rejects-deleting-a-target-its-alias-still-points-to."""
from __future__ import annotations

import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "alias-target-guardrail-rejects-deleting-a-target-its-alias-still-points-to"
GROUP = "change-guardrails"
SERVICES = ["route53"]


def _refused(call):
    """(Code, Message) of the ClientError ``call`` raises; success is a check failure."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was expected to be refused but returned {out!r}")


def _wait_insync(r53, change_id):
    r53.get_waiter("resource_record_sets_changed").wait(
        Id=change_id, WaiterConfig={"Delay": 2, "MaxAttempts": 90}
    )


def _record_sets(r53, zone_id):
    found = []
    for page in r53.get_paginator("list_resource_record_sets").paginate(HostedZoneId=zone_id):
        found.extend(page["ResourceRecordSets"])
    return found


def _drop_zone(r53, zone_id, apex):
    """Delete all non-apex records in one batch (alias and target together), then the zone."""
    try:
        extra = [s for s in _record_sets(r53, zone_id)
                 if not (s["Name"] == apex and s["Type"] in ("SOA", "NS"))]
        if extra:
            r53.change_resource_record_sets(
                HostedZoneId=zone_id,
                ChangeBatch={"Changes": [{"Action": "DELETE", "ResourceRecordSet": s} for s in extra]},
            )
        r53.delete_hosted_zone(Id=zone_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchHostedZone":
            raise


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """With ALIAS_TARGET_CHECK on, deleting a record an alias in the zone points to is refused whole and
    the target survives; deleting the alias and its target in one request is allowed.

    Reference: https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/hosted-zones-change-guardrails.html
    """
    r53 = ctx.client("route53")
    apex = f"{ctx.unique_name('sim2real-atgr')}.example.test."
    made = r53.create_hosted_zone(
        Name=apex, CallerReference=str(uuid.uuid4()),
        HostedZoneConfig={"Comment": "sim2real alias target guardrail", "HostedZoneTier": "ADVANCED"},
        ChangeGuardrails=[{"Name": "ALIAS_TARGET_CHECK", "Status": "ENABLED"}],
    )
    zone_id = made["HostedZone"]["Id"].split("/")[-1]
    ctx.on_cleanup(lambda z=zone_id, a=apex: _drop_zone(r53, z, a))
    _wait_insync(r53, made["ChangeInfo"]["Id"])

    zone = r53.get_hosted_zone(Id=zone_id)["HostedZone"]
    rails = {g["Name"]: g["Status"] for g in zone["Features"]["ChangeGuardrails"]}
    assert rails.get("ALIAS_TARGET_CHECK") == "ENABLED", f"guardrails after create {rails!r}"

    target = f"app.{apex}"
    alias = f"www.{apex}"
    other = f"spare.{apex}"
    target_set = {"Name": target, "Type": "A", "TTL": 60, "ResourceRecords": [{"Value": "192.0.2.10"}]}
    spare_set = {"Name": other, "Type": "A", "TTL": 60, "ResourceRecords": [{"Value": "192.0.2.11"}]}
    alias_set = {"Name": alias, "Type": "A", "AliasTarget": {
        "HostedZoneId": zone_id, "DNSName": target, "EvaluateTargetHealth": False}}
    first = r53.change_resource_record_sets(HostedZoneId=zone_id, ChangeBatch={"Changes": [
        {"Action": "CREATE", "ResourceRecordSet": target_set},
        {"Action": "CREATE", "ResourceRecordSet": spare_set},
    ]})
    _wait_insync(r53, first["ChangeInfo"]["Id"])
    second = r53.change_resource_record_sets(HostedZoneId=zone_id, ChangeBatch={"Changes": [
        {"Action": "CREATE", "ResourceRecordSet": alias_set}]})
    _wait_insync(r53, second["ChangeInfo"]["Id"])

    # Positive control: a record no alias points to can be deleted under the same guardrail.
    freed = r53.change_resource_record_sets(HostedZoneId=zone_id, ChangeBatch={"Changes": [
        {"Action": "DELETE", "ResourceRecordSet": spare_set}]})
    _wait_insync(r53, freed["ChangeInfo"]["Id"])

    got = _refused(lambda: r53.change_resource_record_sets(HostedZoneId=zone_id, ChangeBatch={"Changes": [
        {"Action": "DELETE", "ResourceRecordSet": target_set}]}))
    want = ("InvalidChangeBatch", (
        f"[RRSet with DNS name {target}, type A. ALIAS_TARGET_CHECK: The requested change cannot be "
        f"completed because it would delete a record that is still referenced by alias record '{alias}'. "
        "Remove or retarget the referencing alias record(s), or delete them in the same batch, before "
        "deleting this record.]"))
    assert got == want, f"deleting the alias target gave {got!r}, expected {want!r}"

    names = {(s["Name"], s["Type"]) for s in _record_sets(r53, zone_id)}
    assert (target, "A") in names, f"the refused delete removed the target; records now {sorted(names)!r}"
    assert (alias, "A") in names, f"the alias went missing; records now {sorted(names)!r}"
    assert (other, "A") not in names, f"the unreferenced record was not deleted; records {sorted(names)!r}"

    both = r53.change_resource_record_sets(HostedZoneId=zone_id, ChangeBatch={"Changes": [
        {"Action": "DELETE", "ResourceRecordSet": alias_set},
        {"Action": "DELETE", "ResourceRecordSet": target_set},
    ]})
    _wait_insync(r53, both["ChangeInfo"]["Id"])
    left = {(s["Name"], s["Type"]) for s in _record_sets(r53, zone_id)}
    assert left == {(apex, "NS"), (apex, "SOA")}, f"records after deleting alias and target {sorted(left)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
