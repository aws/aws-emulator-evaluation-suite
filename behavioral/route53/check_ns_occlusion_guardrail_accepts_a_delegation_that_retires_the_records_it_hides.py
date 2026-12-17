"""ns-occlusion-guardrail-accepts-a-delegation-that-retires-the-records-it-hides."""
from __future__ import annotations

import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ns-occlusion-guardrail-accepts-a-delegation-that-retires-the-records-it-hides"
GROUP = "change-guardrails"
SERVICES = ["route53"]

_CHILD_SERVERS = ["ns-a.example.org.", "ns-b.example.org."]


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


def _wipe(r53, zone_id: str, apex: str) -> None:
    """Delete the check's records in one batch, then the zone."""
    doomed = []
    for page in r53.get_paginator("list_resource_record_sets").paginate(HostedZoneId=zone_id):
        for rrset in page["ResourceRecordSets"]:
            if rrset["Name"] != apex or rrset["Type"] not in ("SOA", "NS"):
                doomed.append({"Action": "DELETE", "ResourceRecordSet": rrset})
    if doomed:
        r53.change_resource_record_sets(HostedZoneId=zone_id, ChangeBatch={"Changes": doomed})
    r53.delete_hosted_zone(Id=zone_id)


def _send(r53, zone_id: str, *changes: tuple[str, dict]) -> dict:
    return r53.change_resource_record_sets(
        HostedZoneId=zone_id,
        ChangeBatch={"Changes": [{"Action": a, "ResourceRecordSet": rr} for a, rr in changes]},
    )


def _present(r53, zone_id: str) -> set:
    """(name, type) of every record in the zone."""
    seen = set()
    for page in r53.get_paginator("list_resource_record_sets").paginate(HostedZoneId=zone_id):
        seen.update((r["Name"], r["Type"]) for r in page["ResourceRecordSets"])
    return seen


@tags("axis:happy-path", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """With the occlusion guardrail on, a delegation over an existing record is refused on its own
    but accepted when the same batch deletes that record, as the guardrail judges the net result.

    Reference: https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/hosted-zones-change-guardrails.html
    """
    r53 = ctx.client("route53")
    apex = f"{ctx.unique_name('sim2real-behav-handoff-')}.example.org."
    child = f"team.{apex}"
    legacy = f"legacy.{child}"

    made = r53.create_hosted_zone(
        Name=apex,
        CallerReference=str(uuid.uuid4()),
        HostedZoneConfig={"Comment": "occlusion net result"},
        ChangeGuardrails=[{"Name": "NS_OCCLUSION_CHECK", "Status": "ENABLED"}],
    )
    zone_id = made["HostedZone"]["Id"]
    ctx.on_cleanup(_teardown(lambda: _wipe(r53, zone_id, apex), "NoSuchHostedZone"))

    record = {"Name": legacy, "Type": "A", "TTL": 300, "ResourceRecords": [{"Value": "192.0.2.41"}]}
    delegation = {
        "Name": child,
        "Type": "NS",
        "TTL": 300,
        "ResourceRecords": [{"Value": s} for s in _CHILD_SERVERS],
    }
    _send(r53, zone_id, ("CREATE", record))

    code, msg = _refused(lambda: _send(r53, zone_id, ("CREATE", delegation)))
    # The names are generated per run, so each is replaced by its role before the comparison.
    got = (code, msg.replace(legacy, "<legacy>").replace(child, "<child>"))
    assert got == (
        "InvalidChangeBatch",
        "[RRSet with DNS name <child>, type NS. NS_OCCLUSION_CHECK: The NS record at '<child>' "
        "cannot be created because it would occlude existing record '<legacy>' (A). This record "
        "would become unreachable as queries would be delegated to the new nameservers. Verify "
        "intended records to keep exist in the delegation target zone and delete the records in "
        "this change batch or opt out once you are sure it is safe.]"
    ), f"occlusion refusal with names as roles: {got!r}"
    held = _present(r53, zone_id)
    assert (legacy, "A") in held and (child, "NS") not in held, (
        f"records after the refused delegation: {sorted(held)!r}"
    )

    _send(r53, zone_id, ("DELETE", record), ("CREATE", delegation))
    held = _present(r53, zone_id)
    assert (child, "NS") in held, f"the delegation is missing after the combined batch: {sorted(held)!r}"
    assert (legacy, "A") not in held, f"the hidden record survived the combined batch: {sorted(held)!r}"

    ns = [
        r["Value"]
        for page in r53.get_paginator("list_resource_record_sets").paginate(HostedZoneId=zone_id)
        for rrset in page["ResourceRecordSets"]
        if rrset["Name"] == child and rrset["Type"] == "NS"
        for r in rrset["ResourceRecords"]
    ]
    assert sorted(ns) == sorted(_CHILD_SERVERS), f"name servers of the delegation: {ns!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
