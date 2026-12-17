"""alias-target-guardrail-rejects-deleting-a-record-an-alias-still-names."""
from __future__ import annotations

import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "alias-target-guardrail-rejects-deleting-a-record-an-alias-still-names"
GROUP = "change-guardrails"
SERVICES = ["route53"]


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


def _refused(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the change was expected to be refused, but it was accepted: {answer!r}")


def _clear_and_delete(r53, zone_id: str, apex: str) -> None:
    """One batch deletes every alias and its target together, so the guardrail allows it."""
    gone = []
    for page in r53.get_paginator("list_resource_record_sets").paginate(HostedZoneId=zone_id):
        for rrset in page["ResourceRecordSets"]:
            if rrset["Name"] != apex or rrset["Type"] not in ("SOA", "NS"):
                gone.append({"Action": "DELETE", "ResourceRecordSet": rrset})
    if gone:
        r53.change_resource_record_sets(HostedZoneId=zone_id, ChangeBatch={"Changes": gone})
    r53.delete_hosted_zone(Id=zone_id)


def _records(r53, zone_id: str) -> dict:
    """(name, type) -> the record set, for every record in the zone."""
    out = {}
    for page in r53.get_paginator("list_resource_record_sets").paginate(HostedZoneId=zone_id):
        for rrset in page["ResourceRecordSets"]:
            out[(rrset["Name"], rrset["Type"])] = rrset
    return out


def _batch(r53, zone_id: str, *changes: tuple[str, dict]) -> dict:
    return r53.change_resource_record_sets(
        HostedZoneId=zone_id,
        ChangeBatch={"Changes": [{"Action": a, "ResourceRecordSet": rr} for a, rr in changes]},
    )


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """With the alias target guardrail on, deleting a record that an alias in the zone points to is
    refused and the target stays; changing its value, or deleting it with the alias, is accepted.

    Reference: https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/hosted-zones-change-guardrails.html
    """
    r53 = ctx.client("route53")
    apex = f"{ctx.unique_name('sim2real-behav-alias-')}.test."
    origin = f"origin.{apex}"
    front = f"front.{apex}"

    made = r53.create_hosted_zone(
        Name=apex,
        CallerReference=str(uuid.uuid4()),
        HostedZoneConfig={"Comment": "alias target guardrail", "HostedZoneTier": "ADVANCED"},
        ChangeGuardrails=[{"Name": "ALIAS_TARGET_CHECK", "Status": "ENABLED"}],
    )
    zone_id = made["HostedZone"]["Id"]
    ctx.on_cleanup(_teardown(lambda: _clear_and_delete(r53, zone_id, apex), "NoSuchHostedZone"))
    rails = r53.get_hosted_zone(Id=zone_id)["HostedZone"]["Features"]["ChangeGuardrails"]
    status = {g["Name"]: g["Status"] for g in rails}.get("ALIAS_TARGET_CHECK")
    assert status == "ENABLED", f"ALIAS_TARGET_CHECK on the new zone: {status!r}"

    target = {"Name": origin, "Type": "A", "TTL": 60, "ResourceRecords": [{"Value": "192.0.2.31"}]}
    alias = {
        "Name": front,
        "Type": "A",
        "AliasTarget": {
            "HostedZoneId": zone_id.rsplit("/", 1)[-1],
            "DNSName": origin,
            "EvaluateTargetHealth": False,
        },
    }
    _batch(r53, zone_id, ("CREATE", target), ("CREATE", alias))

    code, msg = _refused(lambda: _batch(r53, zone_id, ("DELETE", target)))
    # The names are generated per run, so each is replaced by its role before the comparison.
    got = (code, msg.replace(origin, "<origin>").replace(front, "<front>"))
    assert got == (
        "InvalidChangeBatch",
        "[RRSet with DNS name <origin>, type A. ALIAS_TARGET_CHECK: The requested change cannot "
        "be completed because it would delete a record that is still referenced by alias record "
        "'<front>'. Remove or retarget the referencing alias record(s), or delete them in the "
        "same batch, before deleting this record.]"
    ), f"alias target refusal with names as roles: {got!r}"
    held = _records(r53, zone_id)
    assert held.get((origin, "A"), {}).get("ResourceRecords") == [{"Value": "192.0.2.31"}], (
        f"the refused delete changed the target: {held.get((origin, 'A'))!r}"
    )

    # A new value for the target is not a deletion.
    moved = dict(target, ResourceRecords=[{"Value": "192.0.2.32"}])
    _batch(r53, zone_id, ("UPSERT", moved))
    held = _records(r53, zone_id)
    assert held[(origin, "A")]["ResourceRecords"] == [{"Value": "192.0.2.32"}], (
        f"the target after its UPSERT: {held[(origin, 'A')]!r}"
    )

    _batch(r53, zone_id, ("DELETE", alias), ("DELETE", moved))
    left = sorted(k for k in _records(r53, zone_id) if k[1] == "A")
    assert left == [], f"A records left after deleting the alias with its target: {left!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
