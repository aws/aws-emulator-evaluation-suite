"""rrset-protections-list-pages-concatenate-to-the-name-then-type-order."""
from __future__ import annotations

import re
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rrset-protections-list-pages-concatenate-to-the-name-then-type-order"
GROUP = "record-protection"
SERVICES = ["route53"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises unless the error is one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _pages(r53, zone_id: str, **extra) -> list:
    """Every page of ListResourceRecordSetProtections, each as a list of (name, type)."""
    pages, kwargs = [], {"HostedZoneId": zone_id, **extra}
    for _ in range(20):
        page = r53.list_resource_record_set_protections(**kwargs)
        pages.append([(p["RecordName"], p["RecordType"]) for p in page["ResourceRecordSetProtections"]])
        if not page.get("NextToken"):
            return pages
        kwargs["NextToken"] = page["NextToken"]
    raise AssertionError(f"listing did not end within 20 pages: {pages!r}")


def _unprotect_all(r53, zone_id: str) -> None:
    keys = [{"RecordName": n, "RecordType": t} for page in _pages(r53, zone_id) for n, t in page]
    if keys:
        r53.delete_resource_record_set_protections(HostedZoneId=zone_id, Protections=keys)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Protections list sorted by record name and then type; pages of two concatenate to the unpaged list
    with no entry twice, and a start name and type begins the listing at that entry, inclusive.

    Reference: https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/rrset-protection.html
    """
    r53 = ctx.client("route53")
    apex = ctx.unique_name("sim2real-behav-rpl").lower().replace("_", "-") + ".example.test."

    zone = r53.create_hosted_zone(Name=apex, CallerReference=str(uuid.uuid4()))
    zone_id = zone["HostedZone"]["Id"].rsplit("/", 1)[-1]
    ctx.on_cleanup(_teardown(lambda z=zone_id: r53.delete_hosted_zone(Id=z), "NoSuchHostedZone"))
    ctx.on_cleanup(_teardown(lambda z=zone_id: _unprotect_all(r53, z), "NoSuchHostedZone"))
    assert re.fullmatch(r"/hostedzone/[A-Z0-9]+", zone["HostedZone"]["Id"]), (
        f"hosted zone id has an unexpected shape: {zone['HostedZone']['Id']!r}"
    )
    assert zone["HostedZone"]["Name"] == apex, f"zone name {zone['HostedZone']['Name']!r} != {apex!r}"

    # Submitted out of order; names are given without the trailing dot, which the listing adds.
    submitted = [("c", "TXT"), ("a", "TXT"), ("b", "MX"), ("a", "MX"), ("b", "TXT")]
    r53.create_resource_record_set_protections(
        HostedZoneId=zone_id,
        Protections=[{"RecordName": f"{label}.{apex[:-1]}", "RecordType": t} for label, t in submitted],
    )
    expected = sorted((f"{label}.{apex}", t) for label, t in submitted)

    whole = _pages(r53, zone_id)
    assert whole == [expected], f"unpaged listing: expected one page {expected!r}, got {whole!r}"

    paged = _pages(r53, zone_id, MaxResults="2")
    assert [len(p) for p in paged] == [2, 2, 1], f"page sizes with MaxResults=2: {[len(p) for p in paged]!r}"
    joined = [entry for page in paged for entry in page]
    assert joined == expected, f"concatenated pages {joined!r} differ from the unpaged list {expected!r}"
    assert len(set(joined)) == len(joined), f"an entry appeared on two pages: {joined!r}"

    tail = _pages(r53, zone_id, StartRecordName=f"b.{apex}", StartRecordType="TXT")
    assert tail == [expected[3:]], f"listing from b TXT: expected {[expected[3:]]!r}, got {tail!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
