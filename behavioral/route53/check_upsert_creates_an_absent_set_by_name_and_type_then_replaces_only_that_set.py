"""upsert-creates-an-absent-set-by-name-and-type-then-replaces-only-that-set."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "upsert-creates-an-absent-set-by-name-and-type-then-replaces-only-that-set"
GROUP = "change-batches"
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


def _record_sets(r53, zone_id: str) -> list:
    pages = r53.get_paginator("list_resource_record_sets").paginate(HostedZoneId=zone_id)
    return [rr for page in pages for rr in page["ResourceRecordSets"]]


def _clear_zone(r53, zone_id: str, apex: str) -> None:
    """Delete every set except the apex NS and SOA, then delete the hosted zone."""
    extra = [rr for rr in _record_sets(r53, zone_id)
             if not (rr["Name"] == apex and rr["Type"] in ("NS", "SOA"))]
    if extra:
        r53.change_resource_record_sets(
            HostedZoneId=zone_id,
            ChangeBatch={"Changes": [{"Action": "DELETE", "ResourceRecordSet": rr} for rr in extra]})
    r53.delete_hosted_zone(Id=zone_id)


def _rejection(fn) -> tuple:
    """``(code, message)`` raised by ``fn``; raises AssertionError when ``fn`` succeeds."""
    try:
        resp = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the request was accepted: {resp!r}")


def _at(r53, zone_id: str, name: str) -> dict:
    """``{type: (ttl, sorted values)}`` of the sets named ``name``."""
    return {rr["Type"]: (rr["TTL"], sorted(v["Value"] for v in rr["ResourceRecords"]))
            for rr in _record_sets(r53, zone_id) if rr["Name"] == name}


def _poll_equal(read, want, what: str, budget_s: float = 60.0):
    deadline = time.monotonic() + budget_s
    while True:
        seen = read()
        if seen == want:
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: wanted {want!r}, last saw {seen!r}")
        time.sleep(2)


def _submit(r53, zone_id: str, action: str, rrset: dict) -> None:
    """Send one change and wait until GetChange reports it INSYNC."""
    info = r53.change_resource_record_sets(
        HostedZoneId=zone_id,
        ChangeBatch={"Changes": [{"Action": action, "ResourceRecordSet": rrset}]})["ChangeInfo"]
    assert info["Status"] in ("PENDING", "INSYNC"), f"{action} change status {info['Status']!r}"
    assert re.fullmatch(r"/change/C[0-9A-Z]{1,31}", info["Id"]), f"{action} change id {info['Id']!r}"
    _poll_equal(lambda: r53.get_change(Id=info["Id"])["ChangeInfo"]["Status"], "INSYNC",
                f"{action} change reaching INSYNC", 180.0)


def _rrset(name: str, rtype: str, ttl: int, *values: str) -> dict:
    return {"Name": name, "Type": rtype, "TTL": ttl, "ResourceRecords": [{"Value": v} for v in values]}


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UPSERT creates a record set that does not exist and replaces one that does, keyed by name and
    type: an UPSERT of AAAA beside an A adds a set, an A UPSERT leaves the AAAA alone, and once
    replaced the old A values no longer delete the set.

    Reference: https://docs.aws.amazon.com/Route53/latest/APIReference/API_ChangeResourceRecordSets.html
    """
    r53 = ctx.client("route53")
    label = ctx.unique_name("sim2real-ups-").lower().replace("_", "-")
    apex = f"{label}.example.org."
    zone = r53.create_hosted_zone(
        Name=apex, CallerReference=ctx.unique_name("sim2real-ups-ref-"),
        HostedZoneConfig={"Comment": "sim2real upsert create or replace", "PrivateZone": False})
    zone_id = zone["HostedZone"]["Id"]
    ctx.on_cleanup(_teardown(lambda z=zone_id: _clear_zone(r53, z, apex), "NoSuchHostedZone"))
    assert re.fullmatch(r"/hostedzone/Z[0-9A-Z]{1,31}", zone_id), f"hosted zone id {zone_id!r}"
    r53.change_tags_for_resource(ResourceType="hostedzone", ResourceId=zone_id.split("/")[-1],
                                 AddTags=[{"Key": "sim2real", "Value": CHECK}])

    host = f"svc.{apex}"
    assert _at(r53, zone_id, host) == {}, f"{host} held sets before the first UPSERT"

    _submit(r53, zone_id, "UPSERT", _rrset(host, "A", 120, "192.0.2.30"))
    _poll_equal(lambda: _at(r53, zone_id, host), {"A": (120, ["192.0.2.30"])},
                "an UPSERT of an absent A set creating it")

    _submit(r53, zone_id, "UPSERT", _rrset(host, "AAAA", 300, "2001:db8::30"))
    _poll_equal(lambda: _at(r53, zone_id, host),
                {"A": (120, ["192.0.2.30"]), "AAAA": (300, ["2001:db8::30"])},
                "an UPSERT of AAAA at a name holding only A adding a second set")

    _submit(r53, zone_id, "UPSERT", _rrset(host, "A", 60, "192.0.2.31", "192.0.2.32"))
    _poll_equal(lambda: _at(r53, zone_id, host),
                {"A": (60, ["192.0.2.31", "192.0.2.32"]), "AAAA": (300, ["2001:db8::30"])},
                "an UPSERT of the existing A set replacing its TTL and values, AAAA untouched")

    code, msg = _rejection(lambda: r53.change_resource_record_sets(
        HostedZoneId=zone_id, ChangeBatch={"Changes": [
            {"Action": "DELETE", "ResourceRecordSet": _rrset(host, "A", 120, "192.0.2.30")}]}))
    expected = (f"[Tried to delete resource record set [name='{host}', type='A'] "
                "but the values provided do not match the current values]")
    assert (code, msg) == ("InvalidChangeBatch", expected), (
        f"deleting A with its replaced values gave {(code, msg)!r}, expected {expected!r}")
    left = _at(r53, zone_id, host)
    assert left["A"] == (60, ["192.0.2.31", "192.0.2.32"]), f"the refused DELETE changed A: {left!r}"

    _submit(r53, zone_id, "DELETE", _rrset(host, "A", 60, "192.0.2.31", "192.0.2.32"))
    _poll_equal(lambda: _at(r53, zone_id, host), {"AAAA": (300, ["2001:db8::30"])},
                "a DELETE with the upserted values removing only the A set")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
