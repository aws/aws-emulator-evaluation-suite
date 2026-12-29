"""ds-record-upsert-at-the-zone-apex-rejected-while-a-child-name-accepts-it."""
from __future__ import annotations

import hashlib
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ds-record-upsert-at-the-zone-apex-rejected-while-a-child-name-accepts-it"
GROUP = "record-types"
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


def _sets(r53, zone_id: str) -> list:
    pages = r53.get_paginator("list_resource_record_sets").paginate(HostedZoneId=zone_id)
    return [rr for page in pages for rr in page["ResourceRecordSets"]]


def _drop(r53, zone_id: str, apex: str) -> None:
    """Delete every set but the apex NS and SOA, then the zone."""
    rest = [rr for rr in _sets(r53, zone_id) if not (rr["Name"] == apex and rr["Type"] in ("NS", "SOA"))]
    if rest:
        r53.change_resource_record_sets(
            HostedZoneId=zone_id,
            ChangeBatch={"Changes": [{"Action": "DELETE", "ResourceRecordSet": rr} for rr in rest]})
    r53.delete_hosted_zone(Id=zone_id)


def _expect_refusal(fn) -> tuple:
    """``(code, message)`` when ``fn`` is refused; raises AssertionError when it is accepted."""
    try:
        reply = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the DS change was accepted but should have been refused: {reply!r}")


def _ds_at(r53, zone_id: str, name: str) -> list:
    return [sorted(v["Value"] for v in rr["ResourceRecords"])
            for rr in _sets(r53, zone_id) if rr["Name"] == name and rr["Type"] == "DS"]


def _settle(read, want, what: str, budget_s: float = 60.0):
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if value == want:
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: wanted {want!r}, last read {value!r}")
        time.sleep(2)


def _upsert(name: str, value: str) -> dict:
    return {"Changes": [{"Action": "UPSERT", "ResourceRecordSet": {
        "Name": name, "Type": "DS", "TTL": 300, "ResourceRecords": [{"Value": value}]}}]}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A DS record belongs to the parent side of a delegation, so an UPSERT of one at the zone apex is
    refused with InvalidChangeBatch and leaves the apex without DS, while the same UPSERT at a child
    name of the zone is accepted.

    Reference: https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/ResourceRecordTypes.html
    """
    r53 = ctx.client("route53")
    label = ctx.unique_name("sim2real-dsapex-").lower().replace("_", "-")
    apex = f"{label}.example.net."
    zone = r53.create_hosted_zone(
        Name=apex, CallerReference=ctx.unique_name("sim2real-dsapex-ref-"),
        HostedZoneConfig={"Comment": "sim2real ds at the apex", "PrivateZone": False})
    zone_id = zone["HostedZone"]["Id"]
    ctx.on_cleanup(_teardown(lambda z=zone_id: _drop(r53, z, apex), "NoSuchHostedZone"))
    assert re.fullmatch(r"/hostedzone/Z[0-9A-Z]{1,31}", zone_id), f"hosted zone id {zone_id!r}"
    r53.change_tags_for_resource(ResourceType="hostedzone", ResourceId=zone_id.split("/")[-1],
                                 AddTags=[{"Key": "sim2real", "Value": CHECK}])

    digest = hashlib.sha256(f"{label} key signing key".encode()).hexdigest().upper()
    value = f"40100 13 2 {digest}"
    child = f"signed.{apex}"

    info = r53.change_resource_record_sets(HostedZoneId=zone_id, ChangeBatch=_upsert(child, value))["ChangeInfo"]
    assert re.fullmatch(r"/change/C[0-9A-Z]{1,31}", info["Id"]), f"change id {info['Id']!r}"
    _settle(lambda: r53.get_change(Id=info["Id"])["ChangeInfo"]["Status"], "INSYNC",
            "the DS UPSERT at a child name reaching INSYNC", 180.0)
    _settle(lambda: _ds_at(r53, zone_id, child), [[value]], "the DS set at the child name")

    code, msg = _expect_refusal(lambda: r53.change_resource_record_sets(
        HostedZoneId=zone_id, ChangeBatch=_upsert(apex, value)))
    expected = f"[RRSet of type DS with DNS name {apex} is not permitted in zone {apex}]"
    assert (code, msg) == ("InvalidChangeBatch", expected), (
        f"a DS UPSERT at the zone apex gave {(code, msg)!r}, expected {expected!r}")
    assert _ds_at(r53, zone_id, apex) == [], "the refused DS UPSERT left a DS set at the apex"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
