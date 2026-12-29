"""alias-target-guardrail-spares-one-weighted-member-and-rejects-deleting-the-last."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "alias-target-guardrail-spares-one-weighted-member-and-rejects-deleting-the-last"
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


def _listing(r53, zone_id: str) -> list:
    pages = r53.get_paginator("list_resource_record_sets").paginate(HostedZoneId=zone_id)
    return [rr for page in pages for rr in page["ResourceRecordSets"]]


def _remove_zone(r53, zone_id: str, apex: str) -> None:
    """Delete aliases first, then the remaining non-apex sets, then the zone."""
    rest = [rr for rr in _listing(r53, zone_id)
            if not (rr["Name"] == apex and rr["Type"] in ("NS", "SOA"))]
    aliases = [rr for rr in rest if "AliasTarget" in rr]
    plain = [rr for rr in rest if "AliasTarget" not in rr]
    if rest:
        r53.change_resource_record_sets(
            HostedZoneId=zone_id,
            ChangeBatch={"Changes": [{"Action": "DELETE", "ResourceRecordSet": rr}
                                     for rr in aliases + plain]})
    r53.delete_hosted_zone(Id=zone_id)


def _refused_with(fn) -> tuple:
    """``(code, message)`` of the refusal; an accepted request raises AssertionError."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was accepted but should have been refused: {out!r}")


def _members(r53, zone_id: str, name: str) -> list:
    """Sorted ``(SetIdentifier, values)`` of the A sets at ``name``."""
    return sorted((rr.get("SetIdentifier"), [v["Value"] for v in rr.get("ResourceRecords", [])])
                  for rr in _listing(r53, zone_id) if rr["Name"] == name and rr["Type"] == "A")


def _wait_for(read, want, what: str, budget_s: float = 60.0):
    deadline = time.monotonic() + budget_s
    while True:
        now = read()
        if now == want:
            return now
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: wanted {want!r}, last read {now!r}")
        time.sleep(2)


def _apply(r53, zone_id: str, changes: list) -> None:
    info = r53.change_resource_record_sets(
        HostedZoneId=zone_id, ChangeBatch={"Changes": changes})["ChangeInfo"]
    assert re.fullmatch(r"/change/C[0-9A-Z]{1,31}", info["Id"]), f"change id {info['Id']!r}"
    _wait_for(lambda: r53.get_change(Id=info["Id"])["ChangeInfo"]["Status"], "INSYNC",
              "the change reaching INSYNC", 180.0)


def _member(name: str, ident: str, address: str) -> dict:
    return {"Name": name, "Type": "A", "SetIdentifier": ident, "Weight": 10, "TTL": 60,
            "ResourceRecords": [{"Value": address}]}


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """With ALIAS_TARGET_CHECK on, deleting one weighted member an alias names is allowed while
    another member of the same name and type remains; deleting the last one is refused and it
    stays, and deleting it together with the alias is accepted.

    Reference: https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/hosted-zones-change-guardrails.html
    """
    r53 = ctx.client("route53")
    label = ctx.unique_name("sim2real-wgt-").lower().replace("_", "-")
    apex = f"{label}.example.net."
    created = r53.create_hosted_zone(
        Name=apex, CallerReference=ctx.unique_name("sim2real-wgt-ref-"),
        HostedZoneConfig={"Comment": "sim2real weighted alias target", "HostedZoneTier": "ADVANCED"},
        ChangeGuardrails=[{"Name": "ALIAS_TARGET_CHECK", "Status": "ENABLED"}])
    zone_id = created["HostedZone"]["Id"]
    ctx.on_cleanup(_teardown(lambda z=zone_id: _remove_zone(r53, z, apex), "NoSuchHostedZone"))
    short_id = zone_id.split("/")[-1]
    assert re.fullmatch(r"/hostedzone/Z[0-9A-Z]{1,31}", zone_id), f"hosted zone id {zone_id!r}"
    r53.change_tags_for_resource(ResourceType="hostedzone", ResourceId=short_id,
                                 AddTags=[{"Key": "sim2real", "Value": CHECK}])

    pool = f"pool.{apex}"
    front = f"front.{apex}"
    blue = _member(pool, "blue", "192.0.2.40")
    green = _member(pool, "green", "192.0.2.41")
    alias = {"Name": front, "Type": "A",
             "AliasTarget": {"HostedZoneId": short_id, "DNSName": pool, "EvaluateTargetHealth": False}}
    _apply(r53, zone_id, [{"Action": "CREATE", "ResourceRecordSet": blue},
                          {"Action": "CREATE", "ResourceRecordSet": green}])
    _apply(r53, zone_id, [{"Action": "CREATE", "ResourceRecordSet": alias}])
    _wait_for(lambda: _members(r53, zone_id, pool),
              [("blue", ["192.0.2.40"]), ("green", ["192.0.2.41"])], "both weighted members")

    _apply(r53, zone_id, [{"Action": "DELETE", "ResourceRecordSet": blue}])
    _wait_for(lambda: _members(r53, zone_id, pool), [("green", ["192.0.2.41"])],
              "deleting one member while another of the same name and type remains")

    code, msg = _refused_with(lambda: r53.change_resource_record_sets(
        HostedZoneId=zone_id, ChangeBatch={"Changes": [{"Action": "DELETE", "ResourceRecordSet": green}]}))
    expected = (
        f"[RRSet with DNS name {pool}, type A, SetIdentifier green. ALIAS_TARGET_CHECK: The requested"
        " change cannot be completed because it would delete a record that is still referenced by"
        f" alias record '{front}'. Remove or retarget the referencing alias record(s), or delete"
        " them in the same batch, before deleting this record.]")
    assert (code, msg) == ("InvalidChangeBatch", expected), (
        f"deleting the last weighted member an alias names gave {(code, msg)!r}, expected {expected!r}")
    kept = _members(r53, zone_id, pool)
    assert kept == [("green", ["192.0.2.41"])], f"the refused delete changed the members: {kept!r}"

    _apply(r53, zone_id, [{"Action": "DELETE", "ResourceRecordSet": alias},
                          {"Action": "DELETE", "ResourceRecordSet": green}])
    _wait_for(lambda: _members(r53, zone_id, pool) + _members(r53, zone_id, front), [],
              "deleting the last member together with its alias")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
