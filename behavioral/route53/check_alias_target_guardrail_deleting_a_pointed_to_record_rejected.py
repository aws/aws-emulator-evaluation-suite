"""alias-target-guardrail-deleting-a-pointed-to-record-rejected."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "alias-target-guardrail-deleting-a-pointed-to-record-rejected"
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


def _drop_zone(r53, zone_id: str, apex: str) -> None:
    """Delete every non-apex record in one batch, so aliases go with their targets, then the zone."""
    leftovers = [
        {"Action": "DELETE", "ResourceRecordSet": rr}
        for page in r53.get_paginator("list_resource_record_sets").paginate(HostedZoneId=zone_id)
        for rr in page["ResourceRecordSets"]
        if not (rr["Name"] == apex and rr["Type"] in ("NS", "SOA"))
    ]
    if leftovers:
        r53.change_resource_record_sets(HostedZoneId=zone_id, ChangeBatch={"Changes": leftovers})
    r53.delete_hosted_zone(Id=zone_id)


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _plain_a(name: str, value: str) -> dict:
    return {"Name": name, "Type": "A", "TTL": 120, "ResourceRecords": [{"Value": value}]}


def _alias_a(name: str, zone_short: str, target: str) -> dict:
    return {
        "Name": name,
        "Type": "A",
        "AliasTarget": {"HostedZoneId": zone_short, "DNSName": target, "EvaluateTargetHealth": False},
    }


def _records(r53, zone_id: str) -> dict:
    """The zone's record sets keyed by (name, type)."""
    return {
        (rr["Name"], rr["Type"]): rr
        for page in r53.get_paginator("list_resource_record_sets").paginate(HostedZoneId=zone_id)
        for rr in page["ResourceRecordSets"]
    }


def _change(r53, zone_id: str, *changes: tuple[str, dict]):
    return r53.change_resource_record_sets(
        HostedZoneId=zone_id,
        ChangeBatch={"Changes": [{"Action": a, "ResourceRecordSet": rr} for a, rr in changes]},
    )


def _guardrail_on(r53, zone_id: str, name: str, ctx) -> None:
    """Wait until GetHostedZone reports guardrail ``name`` ENABLED."""
    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left - 60.0)))
    while True:
        features = r53.get_hosted_zone(Id=zone_id)["HostedZone"].get("Features", {})
        states = {g["Name"]: g["Status"] for g in features.get("ChangeGuardrails", [])}
        if states.get(name) == "ENABLED":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"guardrail {name} never reported ENABLED: {states!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """With ALIAS_TARGET_CHECK on, deleting a record an alias in the zone points to is refused with
    InvalidChangeBatch and nothing changes; editing its values is allowed, and once the alias is
    retargeted the identical delete succeeds.

    Reference: https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/hosted-zones-change-guardrails.html
    """
    r53 = ctx.client("route53")
    apex = f"{ctx.unique_name('sim2real-aliasguard-').lower()}.example.net."
    target = f"origin.{apex}"
    spare = f"spare.{apex}"
    loose = f"loose.{apex}"
    front = f"front.{apex}"

    made = r53.create_hosted_zone(
        Name=apex,
        CallerReference=str(uuid.uuid4()),
        HostedZoneConfig={"Comment": "sim2real alias target guardrail", "HostedZoneTier": "ADVANCED"},
        ChangeGuardrails=[{"Name": "ALIAS_TARGET_CHECK", "Status": "ENABLED"}],
    )
    zone_id = made["HostedZone"]["Id"]
    ctx.on_cleanup(_teardown(lambda: _drop_zone(r53, zone_id, apex), "NoSuchHostedZone"))
    zone_short = zone_id.rsplit("/", 1)[-1]
    assert zone_id == f"/hostedzone/{zone_short}" and zone_short.startswith("Z"), (
        f"hosted zone id {zone_id!r} is not /hostedzone/Z..."
    )
    _guardrail_on(r53, zone_id, "ALIAS_TARGET_CHECK", ctx)

    _change(
        r53, zone_id,
        ("CREATE", _plain_a(target, "192.0.2.10")),
        ("CREATE", _plain_a(spare, "192.0.2.20")),
        ("CREATE", _plain_a(loose, "192.0.2.30")),
    )
    _change(r53, zone_id, ("CREATE", _alias_a(front, zone_short, target)))

    # Positive controls: a record nothing points to can be deleted, and a target's values can change.
    _change(r53, zone_id, ("DELETE", _plain_a(loose, "192.0.2.30")))
    _change(r53, zone_id, ("UPSERT", _plain_a(target, "192.0.2.11")))

    code, msg = _refusal(lambda: _change(r53, zone_id, ("DELETE", _plain_a(target, "192.0.2.11"))))
    expected = (
        f"[RRSet with DNS name {target}, type A. ALIAS_TARGET_CHECK: The requested change cannot be"
        f" completed because it would delete a record that is still referenced by alias record"
        f" '{front}'. Remove or retarget the referencing alias record(s), or delete them in the"
        f" same batch, before deleting this record.]"
    )
    assert (code, msg) == ("InvalidChangeBatch", expected), (
        f"deleting the alias target gave {code!r}: {msg!r}"
    )

    after = _records(r53, zone_id)
    kept = after.get((target, "A"), {}).get("ResourceRecords")
    assert kept == [{"Value": "192.0.2.11"}], f"refused delete left the target as {kept!r}"
    alias = after.get((front, "A"), {}).get("AliasTarget", {})
    assert alias.get("DNSName") == target, f"the alias now points to {alias!r}"
    assert (loose, "A") not in after, f"the unreferenced record survived its delete: {after[(loose, 'A')]!r}"

    _change(r53, zone_id, ("UPSERT", _alias_a(front, zone_short, spare)))
    _change(r53, zone_id, ("DELETE", _plain_a(target, "192.0.2.11")))

    final = _records(r53, zone_id)
    assert (target, "A") not in final, f"the target survived its delete: {final[(target, 'A')]!r}"
    retargeted = final.get((front, "A"), {}).get("AliasTarget", {})
    assert retargeted.get("DNSName") == spare, f"after retargeting, the alias is {retargeted!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
