"""occlusion-guardrail-delegation-over-existing-records-rejected."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "occlusion-guardrail-delegation-over-existing-records-rejected"
GROUP = "change-guardrails"
SERVICES = ["route53"]

_OUTSIDE_NS = ["ns1.example.net.", "ns2.example.net."]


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


def _remove_zone(r53, zone_id: str, apex: str) -> None:
    """Delete the zone after removing every record it holds besides the apex NS and SOA."""
    extra = []
    for page in r53.get_paginator("list_resource_record_sets").paginate(HostedZoneId=zone_id):
        for rr in page["ResourceRecordSets"]:
            if rr["Name"] != apex or rr["Type"] not in ("NS", "SOA"):
                extra.append({"Action": "DELETE", "ResourceRecordSet": rr})
    if extra:
        r53.change_resource_record_sets(HostedZoneId=zone_id, ChangeBatch={"Changes": extra})
    r53.delete_hosted_zone(Id=zone_id)


def _refused(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` meets; raises if it is accepted."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the change was expected to be refused but was accepted: {answer!r}")


def _ns(name: str) -> dict:
    return {"Name": name, "Type": "NS", "TTL": 300,
            "ResourceRecords": [{"Value": v} for v in _OUTSIDE_NS]}


def _a(name: str, value: str) -> dict:
    return {"Name": name, "Type": "A", "TTL": 300, "ResourceRecords": [{"Value": value}]}


def _submit(r53, zone_id: str, *changes: tuple[str, dict]):
    return r53.change_resource_record_sets(
        HostedZoneId=zone_id,
        ChangeBatch={"Changes": [{"Action": act, "ResourceRecordSet": rr} for act, rr in changes]},
    )


def _present(r53, zone_id: str) -> set:
    """(name, type) of every record set in the zone."""
    return {
        (rr["Name"], rr["Type"])
        for page in r53.get_paginator("list_resource_record_sets").paginate(HostedZoneId=zone_id)
        for rr in page["ResourceRecordSets"]
    }


def _await_enabled(ctx, r53, zone_id: str, guardrail: str) -> None:
    """Poll GetHostedZone until ``guardrail`` reads ENABLED."""
    left = ctx.time_left()
    limit = 60.0 if left is None else max(5.0, min(60.0, left - 60.0))
    deadline = time.monotonic() + limit
    while True:
        rails = r53.get_hosted_zone(Id=zone_id)["HostedZone"].get("Features", {})
        status = {g["Name"]: g["Status"] for g in rails.get("ChangeGuardrails", [])}
        if status.get(guardrail) == "ENABLED":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"{guardrail} not ENABLED after {limit:.0f}s: {status!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """With NS_OCCLUSION_CHECK on, an NS record delegating a name that already has records below it is
    refused with InvalidChangeBatch and not created; a delegation with nothing below is accepted, and
    deleting the records below in the same request as the NS create is accepted.

    Reference: https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/hosted-zones-change-guardrails.html
    """
    r53 = ctx.client("route53")
    apex = f"{ctx.unique_name('sim2real-occlude-ns-').lower()}.test."
    branch = f"branch.{apex}"
    leaf = f"app.{branch}"
    empty_branch = f"quiet.{apex}"

    zone = r53.create_hosted_zone(
        Name=apex,
        CallerReference=str(uuid.uuid4()),
        HostedZoneConfig={"Comment": "sim2real occlusion of existing records"},
        ChangeGuardrails=[{"Name": "NS_OCCLUSION_CHECK", "Status": "ENABLED"}],
    )
    zone_id = zone["HostedZone"]["Id"]
    ctx.on_cleanup(_teardown(lambda: _remove_zone(r53, zone_id, apex), "NoSuchHostedZone"))
    assert zone_id.startswith("/hostedzone/Z"), f"hosted zone id {zone_id!r}"
    _await_enabled(ctx, r53, zone_id, "NS_OCCLUSION_CHECK")

    _submit(r53, zone_id, ("CREATE", _a(leaf, "192.0.2.40")))
    # Legal neighbour: delegating a name with nothing under it.
    _submit(r53, zone_id, ("CREATE", _ns(empty_branch)))

    code, msg = _refused(lambda: _submit(r53, zone_id, ("CREATE", _ns(branch))))
    expected = (
        f"[RRSet with DNS name {branch}, type NS. NS_OCCLUSION_CHECK: The NS record at '{branch}'"
        f" cannot be created because it would occlude existing record '{leaf}' (A). This record"
        " would become unreachable as queries would be delegated to the new nameservers. Verify"
        " intended records to keep exist in the delegation target zone and delete the records in"
        " this change batch or opt out once you are sure it is safe.]"
    )
    assert (code, msg) == ("InvalidChangeBatch", expected), (
        f"delegating over {leaf} gave {code!r}: {msg!r}"
    )

    held = _present(r53, zone_id)
    assert (branch, "NS") not in held, f"the refused delegation exists: {sorted(held)!r}"
    assert (leaf, "A") in held, f"the record below the refused delegation is gone: {sorted(held)!r}"
    assert (empty_branch, "NS") in held, f"the accepted delegation is missing: {sorted(held)!r}"

    _submit(r53, zone_id, ("DELETE", _a(leaf, "192.0.2.40")), ("CREATE", _ns(branch)))
    fixed = _present(r53, zone_id)
    assert (branch, "NS") in fixed and (leaf, "A") not in fixed, (
        f"after the combined delete and delegate, the zone holds {sorted(fixed)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
