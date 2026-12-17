"""change-batch-over-1000-record-values-rejected."""
from __future__ import annotations

import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "change-batch-over-1000-record-values-rejected"
GROUP = "resource-record-sets"
SERVICES = ["route53"]

_OVER_LIMIT = ("InvalidChangeBatch", "[Number of records limit of 1000 exceeded.]")
_PER_SET = 200


def _values(count: int) -> list[str]:
    """``count`` distinct documentation-range IPv4 values for one record set."""
    pool = [f"192.0.2.{n}" for n in range(1, 255)] + [f"198.51.100.{n}" for n in range(1, 255)]
    return pool[:count]


def _a_set(name: str, count: int) -> dict:
    return {
        "Name": name,
        "Type": "A",
        "TTL": 120,
        "ResourceRecords": [{"Value": v} for v in _values(count)],
    }


def _sets_in(r53, zone_id: str) -> list[dict]:
    """Every record set of the zone, following ListResourceRecordSets' paging."""
    found, start = [], {}
    while True:
        page = r53.list_resource_record_sets(HostedZoneId=zone_id, **start)
        found.extend(page["ResourceRecordSets"])
        if not page.get("IsTruncated"):
            return found
        start = {"StartRecordName": page["NextRecordName"], "StartRecordType": page["NextRecordType"]}


def _drop_zone(r53, zone_id: str, apex: str) -> None:
    """Delete the zone's own record sets in batches under 1,000 values, then the zone."""
    doomed = [s for s in _sets_in(r53, zone_id) if not (s["Name"] == apex and s["Type"] in ("NS", "SOA"))]
    batch, weight = [], 0
    for rrset in doomed:
        size = len(rrset.get("ResourceRecords", [])) or 1
        if batch and weight + size > 1000:
            r53.change_resource_record_sets(HostedZoneId=zone_id, ChangeBatch={"Changes": batch})
            batch, weight = [], 0
        batch.append({"Action": "DELETE", "ResourceRecordSet": rrset})
        weight += size
    if batch:
        r53.change_resource_record_sets(HostedZoneId=zone_id, ChangeBatch={"Changes": batch})
    r53.delete_hosted_zone(Id=zone_id)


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


def _refusal(fn) -> tuple[str, str]:
    """(code, message) the call raises; an accepted call fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the change batch was accepted, expected a refusal: {answer!r}")


def _value_counts(r53, zone_id: str, prefix: str) -> dict[str, int]:
    return {
        s["Name"]: len(s["ResourceRecords"])
        for s in _sets_in(r53, zone_id)
        if s["Name"].startswith(prefix) and s["Type"] == "A"
    }


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A change batch counts every value of every record set toward its 1,000 ResourceRecord
    elements: 5 sets of 200 values are accepted, one more value refuses the whole batch, and
    the same 1,001 values succeed when split across two requests.

    Reference: https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/DNSLimitations.html
    """
    r53 = ctx.client("route53")
    apex = f"{ctx.unique_name('sim2real-behav-elem-').lower()}.test."

    zone = r53.create_hosted_zone(
        Name=apex,
        CallerReference=str(uuid.uuid4()),
        HostedZoneConfig={"Comment": "sim2real element limit"},
    )
    zone_id = zone["HostedZone"]["Id"]
    ctx.on_cleanup(_teardown(lambda z=zone_id: _drop_zone(r53, z, apex), "NoSuchHostedZone"))

    at_limit = [_a_set(f"lim{i}.{apex}", _PER_SET) for i in range(5)]
    r53.change_resource_record_sets(
        HostedZoneId=zone_id,
        ChangeBatch={"Changes": [{"Action": "CREATE", "ResourceRecordSet": s} for s in at_limit]},
    )
    held = _value_counts(r53, zone_id, "lim")
    assert held == {f"lim{i}.{apex}": _PER_SET for i in range(5)}, (
        f"after a 1,000-value batch the zone holds {held!r}, expected 5 sets of {_PER_SET}"
    )

    over = [_a_set(f"over{i}.{apex}", _PER_SET) for i in range(4)]
    over.append(_a_set(f"over4.{apex}", _PER_SET + 1))
    got = _refusal(
        lambda: r53.change_resource_record_sets(
            HostedZoneId=zone_id,
            ChangeBatch={"Changes": [{"Action": "CREATE", "ResourceRecordSet": s} for s in over]},
        )
    )
    assert got == _OVER_LIMIT, f"a 1,001-value batch gave {got!r}, expected {_OVER_LIMIT!r}"
    leaked = _value_counts(r53, zone_id, "over")
    assert leaked == {}, f"the refused batch still wrote record sets: {leaked!r}"

    r53.change_resource_record_sets(
        HostedZoneId=zone_id,
        ChangeBatch={"Changes": [{"Action": "CREATE", "ResourceRecordSet": s} for s in over[:4]]},
    )
    r53.change_resource_record_sets(
        HostedZoneId=zone_id,
        ChangeBatch={"Changes": [{"Action": "CREATE", "ResourceRecordSet": over[4]}]},
    )
    split = _value_counts(r53, zone_id, "over")
    expected = {f"over{i}.{apex}": _PER_SET for i in range(4)}
    expected[f"over4.{apex}"] = _PER_SET + 1
    assert split == expected, (
        f"the same 1,001 values sent in two requests left {split!r}, expected {expected!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
