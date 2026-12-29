"""change-batch-alias-records-count-toward-the-element-limit-rejected."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "change-batch-alias-records-count-toward-the-element-limit-rejected"
GROUP = "change-batch-limits"
SERVICES = ["route53"]

_SETS = 9
_VALUES_PER_SET = 111  # nine sets of 111 values: 999 ResourceRecord elements
_BATCH_CAP = 1000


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


def _listed(r53, zone_id: str, apex: str) -> list:
    """The zone's record sets other than the apex NS and SOA."""
    out = []
    for page in r53.get_paginator("list_resource_record_sets").paginate(HostedZoneId=zone_id):
        out.extend(
            s for s in page["ResourceRecordSets"]
            if not (s["Name"] == apex and s["Type"] in ("NS", "SOA"))
        )
    return out


def _weight(rrset: dict) -> int:
    """How many ResourceRecord elements a record set adds to a batch."""
    return 1 if "AliasTarget" in rrset else len(rrset["ResourceRecords"])


def _empty_then_delete(r53, zone_id: str, apex: str) -> None:
    """Delete aliases first, then the rest in batches under the element cap, then the zone."""
    sets = _listed(r53, zone_id, apex)
    aliases = [s for s in sets if "AliasTarget" in s]
    others = [s for s in sets if "AliasTarget" not in s]
    chunks, chunk, size = [], [], 0
    for rrset in others:
        if chunk and size + _weight(rrset) > _BATCH_CAP:
            chunks.append(chunk)
            chunk, size = [], 0
        chunk.append(rrset)
        size += _weight(rrset)
    if chunk:
        chunks.append(chunk)
    for group in ([aliases] if aliases else []) + chunks:
        r53.change_resource_record_sets(
            HostedZoneId=zone_id,
            ChangeBatch={"Changes": [{"Action": "DELETE", "ResourceRecordSet": s} for s in group]},
        )
    r53.delete_hosted_zone(Id=zone_id)


def _refused(call) -> tuple:
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the batch was accepted: {answer.get('ChangeInfo')!r}")


def _multi_value(name: str) -> dict:
    values = [{"Value": f"192.0.2.{n}"} for n in range(1, _VALUES_PER_SET + 1)]
    return {"Name": name, "Type": "A", "TTL": 300, "ResourceRecords": values}


def _alias(name: str, zone_short: str, target: str) -> dict:
    return {
        "Name": name,
        "Type": "A",
        "AliasTarget": {"HostedZoneId": zone_short, "DNSName": target, "EvaluateTargetHealth": False},
    }


def _creates(sets: list) -> dict:
    return {"Changes": [{"Action": "CREATE", "ResourceRecordSet": s} for s in sets]}


def _prefixed(ctx, r53, zone_id: str, apex: str, label: str, want: int) -> dict:
    """Poll until ``want`` record sets whose first label starts with ``label`` are listed."""
    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(10.0, min(60.0, left - 60.0)))
    while True:
        got = {s["Name"]: _weight(s) for s in _listed(r53, zone_id, apex) if s["Name"].startswith(label)}
        if len(got) == want:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{label}* record sets {got!r}, expected {want} of them")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An alias record counts as one of a batch's 1,000 ResourceRecord elements: 999 values and one
    alias are accepted, 999 values and two aliases are refused whole, and split in two they succeed.

    Reference: https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/DNSLimitations.html
    """
    r53 = ctx.client("route53")
    apex = f"{ctx.unique_name().lower()}.example.net."
    zone = r53.create_hosted_zone(
        Name=apex,
        CallerReference=str(uuid.uuid4()),
        HostedZoneConfig={"Comment": "alias element count"},
    )
    zone_id = zone["HostedZone"]["Id"]
    ctx.on_cleanup(_teardown(lambda z=zone_id: _empty_then_delete(r53, z, apex), "NoSuchHostedZone"))
    assert re.fullmatch(r"/hostedzone/Z[A-Z0-9]+", zone_id), f"CreateHostedZone returned the zone id {zone_id!r}"
    zone_short = zone_id.rsplit("/", 1)[-1]

    target = f"origin.{apex}"
    r53.change_resource_record_sets(
        HostedZoneId=zone_id,
        ChangeBatch=_creates([{"Name": target, "Type": "A", "TTL": 300,
                               "ResourceRecords": [{"Value": "198.51.100.7"}]}]),
    )

    at_cap = [_multi_value(f"acc{i}.{apex}") for i in range(_SETS)]
    at_cap.append(_alias(f"accalias0.{apex}", zone_short, target))
    r53.change_resource_record_sets(HostedZoneId=zone_id, ChangeBatch=_creates(at_cap))
    accepted = _prefixed(ctx, r53, zone_id, apex, "acc", _SETS + 1)
    assert sum(accepted.values()) == _BATCH_CAP, (
        f"the batch at the cap left {accepted!r}, expected 999 values and one alias"
    )

    over = [_multi_value(f"over{i}.{apex}") for i in range(_SETS)]
    over += [_alias(f"overalias{i}.{apex}", zone_short, target) for i in range(2)]
    got = _refused(lambda: r53.change_resource_record_sets(HostedZoneId=zone_id, ChangeBatch=_creates(over)))
    expected = ("InvalidChangeBatch", "[Number of records limit of 1000 exceeded.]")
    assert got == expected, f"999 values and two aliases gave {got!r}, expected {expected!r}"
    leaked = [s["Name"] for s in _listed(r53, zone_id, apex) if s["Name"].startswith("over")]
    assert leaked == [], f"the refused batch still wrote {sorted(leaked)!r}"

    r53.change_resource_record_sets(HostedZoneId=zone_id, ChangeBatch=_creates(over[:-1]))
    r53.change_resource_record_sets(HostedZoneId=zone_id, ChangeBatch=_creates(over[-1:]))
    split = _prefixed(ctx, r53, zone_id, apex, "over", _SETS + 2)
    aliases = sorted(name for name in split if name.startswith("overalias"))
    assert aliases == [f"overalias0.{apex}", f"overalias1.{apex}"], (
        f"aliases written by the split requests {aliases!r}"
    )
    assert sum(split.values()) == _BATCH_CAP + 1, f"the split requests left {split!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
