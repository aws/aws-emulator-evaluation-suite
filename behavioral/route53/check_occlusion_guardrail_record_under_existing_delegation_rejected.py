"""occlusion-guardrail-record-under-existing-delegation-rejected."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "occlusion-guardrail-record-under-existing-delegation-rejected"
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


def _purge(r53, zone_id: str, apex: str) -> None:
    """Clear the non-apex records in one request, then delete the hosted zone."""
    batch = []
    pages = r53.get_paginator("list_resource_record_sets").paginate(HostedZoneId=zone_id)
    for page in pages:
        batch += [
            {"Action": "DELETE", "ResourceRecordSet": rr}
            for rr in page["ResourceRecordSets"]
            if (rr["Name"], rr["Type"]) not in ((apex, "NS"), (apex, "SOA"))
        ]
    if batch:
        r53.change_resource_record_sets(HostedZoneId=zone_id, ChangeBatch={"Changes": batch})
    r53.delete_hosted_zone(Id=zone_id)


def _expect_refusal(fn) -> tuple[str, str]:
    """Run ``fn`` and return its error's code and message; an accepted call raises."""
    try:
        reply = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError(f"expected the change batch to be refused, got {reply!r}")


def _rrset(name: str, rtype: str, *values: str) -> dict:
    return {"Name": name, "Type": rtype, "TTL": 600,
            "ResourceRecords": [{"Value": v} for v in values]}


def _one(r53, zone_id: str, action: str, rrset: dict):
    return r53.change_resource_record_sets(
        HostedZoneId=zone_id,
        ChangeBatch={"Changes": [{"Action": action, "ResourceRecordSet": rrset}]},
    )


def _names(r53, zone_id: str) -> set:
    pages = r53.get_paginator("list_resource_record_sets").paginate(HostedZoneId=zone_id)
    return {(rr["Name"], rr["Type"]) for page in pages for rr in page["ResourceRecordSets"]}


def _rail_state(ctx, r53, zone_id: str, rail: str, want: str) -> None:
    """Poll GetHostedZone until guardrail ``rail`` reports ``want``."""
    left = ctx.time_left()
    cap_s = 90.0 if left is None else max(5.0, min(90.0, left - 60.0))
    deadline = time.monotonic() + cap_s
    while True:
        feats = r53.get_hosted_zone(Id=zone_id)["HostedZone"].get("Features", {})
        seen = {g["Name"]: g["Status"] for g in feats.get("ChangeGuardrails", [])}
        if seen.get(rail) == want:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"{rail} did not reach {want} in {cap_s:.0f}s: {seen!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """With NS_OCCLUSION_CHECK on, an A record under a delegated subdomain is refused with
    InvalidChangeBatch and not created, while a glue record for the delegation's own name server is
    accepted; with the guardrail turned off the identical request succeeds.

    Reference: https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/hosted-zones-change-guardrails.html
    """
    r53 = ctx.client("route53")
    apex = f"{ctx.unique_name('sim2real-occlude-rec-').lower()}.example.net."
    child = f"sub.{apex}"
    glue = f"ns1.{child}"
    hidden = f"app.{child}"

    created = r53.create_hosted_zone(
        Name=apex,
        CallerReference=str(uuid.uuid4()),
        HostedZoneConfig={"Comment": "sim2real records under a delegation"},
        ChangeGuardrails=[{"Name": "NS_OCCLUSION_CHECK", "Status": "ENABLED"}],
    )
    zone_id = created["HostedZone"]["Id"]
    ctx.on_cleanup(_teardown(lambda: _purge(r53, zone_id, apex), "NoSuchHostedZone"))
    assert zone_id.startswith("/hostedzone/Z"), f"hosted zone id {zone_id!r}"
    _rail_state(ctx, r53, zone_id, "NS_OCCLUSION_CHECK", "ENABLED")

    _one(r53, zone_id, "CREATE", _rrset(child, "NS", glue, "ns2.example.com."))
    # Glue for an in-zone name server of the delegation is allowed below it.
    _one(r53, zone_id, "CREATE", _rrset(glue, "A", "192.0.2.53"))

    blocked = _rrset(hidden, "A", "192.0.2.80")
    code, msg = _expect_refusal(lambda: _one(r53, zone_id, "CREATE", blocked))
    expected = (
        f"[RRSet with DNS name {hidden}, type A. NS_OCCLUSION_CHECK: The A record '{hidden}' cannot"
        f" be created because it would be occluded by the NS delegation at '{child}'. Records below"
        " an NS delegation are served by the delegated nameservers, not this hosted zone. Create"
        " the records in the child zone or remove the parent NS in the same batch if safe.]"
    )
    assert (code, msg) == ("InvalidChangeBatch", expected), (
        f"a record under the delegation gave {code!r}: {msg!r}"
    )
    now = _names(r53, zone_id)
    assert (hidden, "A") not in now, f"the refused record exists: {sorted(now)!r}"
    assert {(child, "NS"), (glue, "A")} <= now, f"delegation or glue missing: {sorted(now)!r}"

    r53.update_hosted_zone_features(
        HostedZoneId=zone_id,
        ChangeGuardrails=[{"Name": "NS_OCCLUSION_CHECK", "Status": "DISABLED"}],
    )
    _rail_state(ctx, r53, zone_id, "NS_OCCLUSION_CHECK", "DISABLED")
    _one(r53, zone_id, "CREATE", blocked)
    later = _names(r53, zone_id)
    assert (hidden, "A") in later, f"with the guardrail off the record is absent: {sorted(later)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
