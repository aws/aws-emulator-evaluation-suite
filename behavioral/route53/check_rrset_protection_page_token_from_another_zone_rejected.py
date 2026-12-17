"""rrset-protection-page-token-from-another-zone-rejected."""
from __future__ import annotations

import re
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rrset-protection-page-token-from-another-zone-rejected"
GROUP = "record-protection"
SERVICES = ["route53"]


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


def _refusal(fn) -> tuple:
    """(code, message) of the ClientError ``fn()`` raises; a success fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the listing was expected to be refused, but it answered {answer!r}")


def _keys(page) -> list:
    return [(p["RecordName"], p["RecordType"]) for p in page["ResourceRecordSetProtections"]]


def _all_protections(r53, zone_id: str) -> list:
    """Every protection in the zone, following NextToken to the end."""
    found, args = [], {"HostedZoneId": zone_id}
    for _ in range(30):
        page = r53.list_resource_record_set_protections(**args)
        found.extend(_keys(page))
        if not page.get("NextToken"):
            return found
        args["NextToken"] = page["NextToken"]
    raise AssertionError(f"protection listing did not end in 30 pages: {found!r}")


def _drop_protections(r53, zone_id: str) -> None:
    held = [{"RecordName": n, "RecordType": t} for n, t in _all_protections(r53, zone_id)]
    if held:
        r53.delete_resource_record_set_protections(HostedZoneId=zone_id, Protections=held)


def _zone(ctx, r53, stem: str):
    """A fresh public zone under example.test with its protections removed before its delete."""
    apex = ctx.unique_name(stem).lower().replace("_", "-") + ".example.test."
    made = r53.create_hosted_zone(Name=apex, CallerReference=str(uuid.uuid4()))
    full_id = made["HostedZone"]["Id"]
    zone_id = full_id.rsplit("/", 1)[-1]
    ctx.on_cleanup(_teardown(lambda z=zone_id: r53.delete_hosted_zone(Id=z), "NoSuchHostedZone"))
    ctx.on_cleanup(_teardown(lambda z=zone_id: _drop_protections(r53, z), "NoSuchHostedZone"))
    assert re.fullmatch(r"/hostedzone/[A-Z0-9]{1,32}", full_id), f"zone id shape: {full_id!r}"
    return zone_id, apex


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A protections page token works only on the zone that issued it: replayed on another zone it
    is refused with InvalidPaginationToken and lists nothing, while each zone pages with its own.

    Reference: https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/rrset-protection.html
    """
    r53 = ctx.client("route53")
    zone_a, apex_a = _zone(ctx, r53, "ptok-a")
    zone_b, apex_b = _zone(ctx, r53, "ptok-b")

    r53.create_resource_record_set_protections(
        HostedZoneId=zone_a,
        Protections=[{"RecordName": f"{lbl}.{apex_a[:-1]}", "RecordType": "TXT"}
                     for lbl in ("north", "south", "west")],
    )
    r53.create_resource_record_set_protections(
        HostedZoneId=zone_b,
        Protections=[{"RecordName": f"{lbl}.{apex_b[:-1]}", "RecordType": "CNAME"}
                     for lbl in ("alpha", "beta")],
    )
    want_a = [(f"{lbl}.{apex_a}", "TXT") for lbl in ("north", "south", "west")]
    want_b = [(f"{lbl}.{apex_b}", "CNAME") for lbl in ("alpha", "beta")]

    first_a = r53.list_resource_record_set_protections(HostedZoneId=zone_a, MaxResults="1")
    assert _keys(first_a) == want_a[:1], f"zone A first page: {_keys(first_a)!r}"
    token_a = first_a.get("NextToken")
    assert isinstance(token_a, str) and 1 <= len(token_a) <= 1024, (
        f"zone A first page carries NextToken {token_a!r}, expected a 1-1024 character string"
    )

    # Positive control: the token continues the zone that issued it.
    second_a = r53.list_resource_record_set_protections(
        HostedZoneId=zone_a, MaxResults="1", NextToken=token_a
    )
    assert _keys(second_a) == want_a[1:2], f"zone A second page: {_keys(second_a)!r}"

    # Break one thing: the same token, sent with the other zone's id.
    code, message = _refusal(lambda: r53.list_resource_record_set_protections(
        HostedZoneId=zone_b, MaxResults="1", NextToken=token_a))
    assert (code, message) == ("InvalidPaginationToken", "The nextToken provided is invalid."), (
        f"zone A's token on zone B answered {code!r}: {message!r}"
    )

    # Zone B still pages with its own token and never shows zone A's protections.
    first_b = r53.list_resource_record_set_protections(HostedZoneId=zone_b, MaxResults="1")
    token_b = first_b.get("NextToken")
    assert isinstance(token_b, str) and token_b, f"zone B first page NextToken {token_b!r}"
    rest_b = r53.list_resource_record_set_protections(
        HostedZoneId=zone_b, MaxResults="1", NextToken=token_b
    )
    paged_b = _keys(first_b) + _keys(rest_b)
    assert paged_b == want_b, f"zone B paged {paged_b!r}, expected {want_b!r}"
    assert not rest_b.get("NextToken"), f"zone B's last page still carries {rest_b.get('NextToken')!r}"
    after_a = _all_protections(r53, zone_a)
    assert after_a == want_a, f"zone A lists {after_a!r} after the refused call"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
