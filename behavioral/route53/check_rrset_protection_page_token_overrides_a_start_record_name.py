"""rrset-protection-page-token-overrides-a-start-record-name."""
from __future__ import annotations

import re
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rrset-protection-page-token-overrides-a-start-record-name"
GROUP = "record-protection"
SERVICES = ["route53"]

_LABELS = ("amber", "birch", "cedar", "delta")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _entries(page) -> list:
    return [(p["RecordName"], p["RecordType"]) for p in page["ResourceRecordSetProtections"]]


def _clear(r53, zone_id: str) -> None:
    """Delete every protection in the zone so the zone itself can be deleted."""
    held, args = [], {"HostedZoneId": zone_id}
    for _ in range(30):
        page = r53.list_resource_record_set_protections(**args)
        held.extend({"RecordName": n, "RecordType": t} for n, t in _entries(page))
        if not page.get("NextToken"):
            break
        args["NextToken"] = page["NextToken"]
    if held:
        r53.delete_resource_record_set_protections(HostedZoneId=zone_id, Protections=held)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """With NextToken and StartRecordName both given, the protections listing resumes where the
    token left off and ignores the start name, which alone would begin the list at that name.

    Reference: https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/rrset-protection.html
    """
    r53 = ctx.client("route53")
    apex = ctx.unique_name("pstart").lower().replace("_", "-") + ".example.test."
    made = r53.create_hosted_zone(Name=apex, CallerReference=str(uuid.uuid4()))
    zone_id = made["HostedZone"]["Id"].rsplit("/", 1)[-1]
    ctx.on_cleanup(_teardown(lambda z=zone_id: r53.delete_hosted_zone(Id=z), "NoSuchHostedZone"))
    ctx.on_cleanup(_teardown(lambda z=zone_id: _clear(r53, z), "NoSuchHostedZone"))
    assert re.fullmatch(r"[A-Z0-9]{1,32}", zone_id), f"zone id shape: {made['HostedZone']['Id']!r}"

    r53.create_resource_record_set_protections(
        HostedZoneId=zone_id,
        Protections=[{"RecordName": f"{lbl}.{apex[:-1]}", "RecordType": "A"} for lbl in _LABELS],
    )
    names = [(f"{lbl}.{apex}", "A") for lbl in _LABELS]
    last_name = names[-1][0]

    head = r53.list_resource_record_set_protections(HostedZoneId=zone_id, MaxResults="2")
    assert _entries(head) == names[:2], f"first page of two: {_entries(head)!r}"
    token = head.get("NextToken")
    assert isinstance(token, str) and 1 <= len(token) <= 1024, f"first page NextToken {token!r}"

    # Control: the start name alone begins the listing at that name, inclusive.
    from_start = r53.list_resource_record_set_protections(
        HostedZoneId=zone_id, MaxResults="2", StartRecordName=last_name, StartRecordType="A"
    )
    assert _entries(from_start) == names[3:], f"listing from {last_name!r}: {_entries(from_start)!r}"
    assert not from_start.get("NextToken"), f"the last entry's page has {from_start.get('NextToken')!r}"

    # Both given: the token decides where the page starts.
    resumed = r53.list_resource_record_set_protections(
        HostedZoneId=zone_id, MaxResults="2", NextToken=token,
        StartRecordName=last_name, StartRecordType="A",
    )
    assert _entries(resumed) == names[2:4], (
        f"token plus start name listed {_entries(resumed)!r}, the token's page is {names[2:4]!r}"
    )
    assert not resumed.get("NextToken"), f"the final page carries {resumed.get('NextToken')!r}"
    joined = _entries(head) + _entries(resumed)
    assert joined == names, f"pages joined to {joined!r}, expected {names!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
