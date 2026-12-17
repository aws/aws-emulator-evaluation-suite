"""alias-target-guardrail-rejects-deleting-an-aliased-record."""
from __future__ import annotations

import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "alias-target-guardrail-rejects-deleting-an-aliased-record"
GROUP = "change-guardrails"
SERVICES = ["route53"]

_EXPECTED_GUARDRAILS = {
    "NS_FORMAT_CHECK": "ENABLED",
    "NS_DELEGATION_AUTHORITY_CHECK": "ENABLED",
    "NS_OCCLUSION_CHECK": "DISABLED",
    "ALIAS_TARGET_CHECK": "ENABLED",
    "ACTIVE_RECORD_CHECK": "DISABLED",
    "ACTIVE_DELEGATION_CHECK": "DISABLED",
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_zone(r53, zone_id: str, apex: str) -> None:
    """Delete every record the check added in one batch, so aliases go with their targets."""
    added = [
        rr
        for page in r53.get_paginator("list_resource_record_sets").paginate(HostedZoneId=zone_id)
        for rr in page["ResourceRecordSets"]
        if not (rr["Name"] == apex and rr["Type"] in ("NS", "SOA"))
    ]
    if added:
        r53.change_resource_record_sets(
            HostedZoneId=zone_id,
            ChangeBatch={"Changes": [{"Action": "DELETE", "ResourceRecordSet": rr} for rr in added]},
        )
    r53.delete_hosted_zone(Id=zone_id)


def _refused(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises naming its answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call succeeded with {answer!r}")


def _plain_a(name: str, address: str) -> dict:
    return {"Name": name, "Type": "A", "TTL": 120, "ResourceRecords": [{"Value": address}]}


def _records_named(r53, zone_id: str, name: str) -> list:
    """The A record sets at ``name`` exactly."""
    page = r53.list_resource_record_sets(
        HostedZoneId=zone_id, StartRecordName=name, StartRecordType="A", MaxItems="5"
    )
    return [rr for rr in page["ResourceRecordSets"] if rr["Name"] == name and rr["Type"] == "A"]


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """With the alias target guardrail on, an ADVANCED zone refuses to delete a record an alias
    points to with InvalidChangeBatch and keeps it; changing its value, or deleting it together
    with the alias, is accepted. GetHostedZone lists all six guardrails with their status.

    Reference: https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/hosted-zones-change-guardrails.html
    """
    r53 = ctx.client("route53")
    apex = f"{ctx.unique_name('sim2real-behav-aliasguard-').lower()}.example."
    target = f"app.{apex}"
    alias = f"www.{apex}"
    spare = f"spare.{apex}"

    created = r53.create_hosted_zone(
        Name=apex,
        CallerReference=str(uuid.uuid4()),
        HostedZoneConfig={"Comment": "alias target guardrail", "HostedZoneTier": "ADVANCED"},
        ChangeGuardrails=[{"Name": "ALIAS_TARGET_CHECK", "Status": "ENABLED"}],
    )
    zone_id = created["HostedZone"]["Id"]
    ctx.on_cleanup(_teardown(lambda: _drop_zone(r53, zone_id, apex), "NoSuchHostedZone"))
    short_id = zone_id.rsplit("/", 1)[-1]
    assert zone_id == f"/hostedzone/{short_id}" and short_id.isalnum(), f"zone id {zone_id!r}"

    features = r53.get_hosted_zone(Id=zone_id)["HostedZone"].get("Features", {})
    listed = [(g["Name"], g["Status"]) for g in features.get("ChangeGuardrails", [])]
    assert sorted(listed) == sorted(_EXPECTED_GUARDRAILS.items()), (
        f"guardrails listed {listed!r}, expected each of {_EXPECTED_GUARDRAILS!r} once"
    )

    pointer = {
        "Name": alias,
        "Type": "A",
        "AliasTarget": {"HostedZoneId": short_id, "DNSName": target, "EvaluateTargetHealth": False},
    }
    r53.change_resource_record_sets(
        HostedZoneId=zone_id,
        ChangeBatch={
            "Changes": [
                {"Action": "CREATE", "ResourceRecordSet": _plain_a(target, "192.0.2.10")},
                {"Action": "CREATE", "ResourceRecordSet": _plain_a(spare, "192.0.2.20")},
                {"Action": "CREATE", "ResourceRecordSet": pointer},
            ]
        },
    )

    # A record no alias points to still deletes under the guardrail.
    r53.change_resource_record_sets(
        HostedZoneId=zone_id,
        ChangeBatch={"Changes": [{"Action": "DELETE", "ResourceRecordSet": _plain_a(spare, "192.0.2.20")}]},
    )
    assert _records_named(r53, zone_id, spare) == [], "the unaliased record was not deleted"

    code, msg = _refused(
        lambda: r53.change_resource_record_sets(
            HostedZoneId=zone_id,
            ChangeBatch={
                "Changes": [{"Action": "DELETE", "ResourceRecordSet": _plain_a(target, "192.0.2.10")}]
            },
        )
    )
    expected = (
        f"[RRSet with DNS name {target}, type A. ALIAS_TARGET_CHECK: The requested change cannot"
        " be completed because it would delete a record that is still referenced by alias record"
        f" '{alias}'. Remove or retarget the referencing alias record(s), or delete them in the"
        " same batch, before deleting this record.]"
    )
    assert code == "InvalidChangeBatch", f"deleting the alias target gave {code!r}: {msg!r}"
    assert msg == expected, f"InvalidChangeBatch message {msg!r}"

    kept = _records_named(r53, zone_id, target)
    assert [[v["Value"] for v in rr["ResourceRecords"]] for rr in kept] == [["192.0.2.10"]], (
        f"the refused delete changed the target record: {kept!r}"
    )

    r53.change_resource_record_sets(
        HostedZoneId=zone_id,
        ChangeBatch={"Changes": [{"Action": "UPSERT", "ResourceRecordSet": _plain_a(target, "192.0.2.11")}]},
    )
    moved = _records_named(r53, zone_id, target)
    assert [[v["Value"] for v in rr["ResourceRecords"]] for rr in moved] == [["192.0.2.11"]], (
        f"changing the target's value was not applied: {moved!r}"
    )

    r53.change_resource_record_sets(
        HostedZoneId=zone_id,
        ChangeBatch={
            "Changes": [
                {"Action": "DELETE", "ResourceRecordSet": pointer},
                {"Action": "DELETE", "ResourceRecordSet": _plain_a(target, "192.0.2.11")},
            ]
        },
    )
    left = _records_named(r53, zone_id, target) + _records_named(r53, zone_id, alias)
    assert left == [], f"deleting the alias with its target left {left!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
