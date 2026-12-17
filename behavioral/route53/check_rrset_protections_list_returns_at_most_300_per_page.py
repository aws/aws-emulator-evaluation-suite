"""rrset-protections-list-returns-at-most-300-per-page."""
from __future__ import annotations

import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rrset-protections-list-returns-at-most-300-per-page"
GROUP = "rrset-protection"
SERVICES = ["route53"]

_PAGE_CAP = 300
_PER_REQUEST = 100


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


def _listed(r53, zone_id: str) -> list:
    """Every protection in the zone as ``(name, type)``, following NextToken to the end."""
    out, token = [], None
    for _ in range(50):
        kwargs = {"HostedZoneId": zone_id}
        if token:
            kwargs["NextToken"] = token
        page = r53.list_resource_record_set_protections(**kwargs)
        out.extend((p["RecordName"], p["RecordType"]) for p in page["ResourceRecordSetProtections"])
        token = page.get("NextToken")
        if not token:
            return out
    raise AssertionError("the protections listing never ended")


def _unprotect_and_delete(r53, zone_id: str) -> None:
    """Delete every protection in the zone, a request's worth per call, then the zone itself."""
    keys = [{"RecordName": n, "RecordType": t} for n, t in _listed(r53, zone_id)]
    for start in range(0, len(keys), _PER_REQUEST):
        r53.delete_resource_record_set_protections(
            HostedZoneId=zone_id, Protections=keys[start:start + _PER_REQUEST]
        )
    r53.delete_hosted_zone(Id=zone_id)


def _page(r53, zone_id: str, **kwargs) -> tuple[list, str | None]:
    page = r53.list_resource_record_set_protections(HostedZoneId=zone_id, **kwargs)
    found = [(p["RecordName"], p["RecordType"]) for p in page["ResourceRecordSetProtections"]]
    return found, page.get("NextToken")


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A zone holding 301 protections lists at most 300 per page, the documented MaxResults
    maximum, whether MaxResults is absent, 300 or 301, and the next page returns the one left;
    a MaxResults below 300 is honoured.

    Reference: https://docs.aws.amazon.com/Route53/latest/APIReference/API_ListResourceRecordSetProtections.html
    """
    r53 = ctx.client("route53")
    apex = f"{ctx.unique_name('sim2real-behav-pcap-').lower()}.example.test."
    wanted = [(f"h{i:03d}.{apex}", "TXT") for i in range(_PAGE_CAP + 1)]

    made = r53.create_hosted_zone(Name=apex, CallerReference=str(uuid.uuid4()))
    zone_id = made["HostedZone"]["Id"].rsplit("/", 1)[-1]
    ctx.on_cleanup(_teardown(lambda z=zone_id: _unprotect_and_delete(r53, z), "NoSuchHostedZone"))

    for start in range(0, len(wanted), _PER_REQUEST):
        r53.create_resource_record_set_protections(
            HostedZoneId=zone_id,
            Protections=[
                {"RecordName": n, "RecordType": t, "Comment": "page cap"}
                for n, t in wanted[start:start + _PER_REQUEST]
            ],
        )

    everything = _listed(r53, zone_id)
    assert len(everything) == len(set(everything)), "a protection was listed twice"
    assert sorted(everything) == sorted(wanted), (
        f"listing holds {len(everything)} protections, {len(set(wanted) - set(everything))} "
        f"created ones missing and {len(set(everything) - set(wanted))} unknown ones"
    )

    for asked in (None, str(_PAGE_CAP), str(_PAGE_CAP + 1)):
        kwargs = {} if asked is None else {"MaxResults": asked}
        first, token = _page(r53, zone_id, **kwargs)
        assert len(first) == _PAGE_CAP, f"MaxResults={asked!r} returned {len(first)} protections"
        assert token, f"MaxResults={asked!r} returned a full page but no NextToken"
        rest, after = _page(r53, zone_id, NextToken=token, **kwargs)
        assert len(rest) == 1 and after is None, (
            f"MaxResults={asked!r}: the next page held {len(rest)} with NextToken {after!r}"
        )
        assert sorted(first + rest) == sorted(wanted), (
            f"MaxResults={asked!r}: the two pages do not cover the 301 protections exactly"
        )

    smaller, token = _page(r53, zone_id, MaxResults=str(_PAGE_CAP - 1))
    assert len(smaller) == _PAGE_CAP - 1 and token, (
        f"MaxResults={_PAGE_CAP - 1} returned {len(smaller)} with NextToken {bool(token)}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
