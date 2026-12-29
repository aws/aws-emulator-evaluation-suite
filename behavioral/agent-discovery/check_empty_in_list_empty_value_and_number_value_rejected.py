"""empty-in-list-empty-value-and-number-value-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'empty-in-list-empty-value-and-number-value-rejected'
GROUP = 'filters'
SERVICES = ['agent-discovery']

# Among the commercial Regions this runs in, only us-east-1 serves this API.
_REGION = "us-east-1"
_PAGE_CAP = 50


def _matching(ctx, ad, filters=None) -> list[dict]:
    """The records one search returns across all its pages."""
    req: dict = {"maxResults": 100}
    if filters is not None:
        req["filters"] = filters
    found: list[dict] = []
    for _ in range(_PAGE_CAP):
        page = ad.search_public_records(**req)
        found += page["records"]
        if "nextToken" not in page:
            return found
        assert (ctx.time_left() or 900.0) > 20, f"time ran out paging a search on {filters!r}"
        token = page["nextToken"]
        assert isinstance(token, str) and token, f"a search on {filters!r} returned nextToken {token!r}"
        req["nextToken"] = token
    raise AssertionError(f"a search on {filters!r} did not end within {_PAGE_CAP} pages")


def _ids(records: list[dict]) -> set[str]:
    return {json.dumps(r["identifier"], sort_keys=True) for r in records}


def _carrying(records: list[dict], holds) -> set[str]:
    return _ids([r for r in records if holds(r)])


def _refused(ad, filters) -> tuple[str, str]:
    """The (code, message) a search on ``filters`` is refused with; an accepted search raises."""
    try:
        page = ad.search_public_records(filters=filters, maxResults=10)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"a search on {filters!r} was accepted with {len(page['records'])} record(s)")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """An $in of no values, an empty-string value and a number value are each refused with a
    ValidationException, while a one-value $in, a one-character prefix and a string value filter.
    """
    ad = ctx.client("agent-discovery", region=_REGION)
    index = _matching(ctx, ad)
    assert index, "the unfiltered search returned no records"
    rtype = index[0]["recordType"]

    eq_before = _ids(_matching(ctx, ad, {"recordType": {"$eq": rtype}}))
    one_value = _matching(ctx, ad, {"recordType": {"$in": [rtype]}})
    eq_after = _ids(_matching(ctx, ad, {"recordType": {"$eq": rtype}}))
    kinds = sorted({r["recordType"] for r in one_value})
    assert kinds == [rtype], f"recordType $in [{rtype!r}] returned types {kinds!r}"
    assert (eq_before & eq_after) <= _ids(one_value) <= (eq_before | eq_after), (
        f"recordType $in [{rtype!r}] returned {len(one_value)} records, "
        f"$eq returned {len(eq_before)} then {len(eq_after)}"
    )
    got = _refused(ad, {"recordType": {"$in": []}})
    assert got == ("ValidationException", "$in on 'recordType' takes an array of 1-25 values."), (
        f"recordType $in [] was refused with {got!r}"
    )

    uri = next((r["identifier"]["uri"] for r in index if r["identifier"].get("uri")), None)
    assert uri, "no record of the unfiltered search carries a uri identifier"
    lead = uri[:1]
    version = next((r["recordVersion"] for r in index if r.get("recordVersion")), None)
    assert version, "no record of the unfiltered search carries a recordVersion"
    prefixed = _matching(ctx, ad, {"identifier": {"$prefix": lead}})
    versioned = _matching(ctx, ad, {"recordVersion": {"$eq": version}})
    index_after = _matching(ctx, ad)

    def has_lead(r):
        return r["identifier"].get("uri", "").startswith(lead)

    def has_version(r):
        return r.get("recordVersion") == version

    for label, got_records, holds in (
        (f"identifier $prefix {lead!r}", prefixed, has_lead),
        (f"recordVersion $eq {version!r}", versioned, has_version),
    ):
        assert got_records, f"{label} on a value a record carries returned no records"
        off = sum(1 for r in got_records if not holds(r))
        assert not off, f"{label} returned {off} record(s) that do not carry the value"
        stable = _carrying(index, holds) & _carrying(index_after, holds)
        missing = stable - _ids(got_records)
        assert not missing, f"{label} omitted {len(missing)} record(s) that carry the value in both unfiltered reads"

    got = _refused(ad, {"identifier": {"$prefix": ""}})
    assert got == ("ValidationException", "Filter values for 'identifier' are strings of 1-512 characters."), (
        f"identifier $prefix '' was refused with {got!r}"
    )
    got = _refused(ad, {"recordVersion": {"$eq": 1}})
    assert got == ("ValidationException", "Filter values for 'recordVersion' are strings of 1-512 characters."), (
        f"recordVersion $eq 1 was refused with {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
