"""filter-condition-and-value-count-limits-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'filter-condition-and-value-count-limits-rejected'
GROUP = 'filters'
SERVICES = ['agent-discovery']

# AWS serves this API from us-east-1 among the commercial Regions this runs in.
_REGION = "us-east-1"
_MAX_PAGES = 20


def _absent_domain(i: int) -> str:
    """A domain no publisher can hold: .invalid is reserved."""
    return f"absent-{i}.invalid"


def _search_all(ad, filters=None) -> list[dict]:
    """Every record a search returns, read page by page until no nextToken remains."""
    request = {"maxResults": 100}
    if filters is not None:
        request["filters"] = filters
    records: list[dict] = []
    for _ in range(_MAX_PAGES):
        page = ad.search_public_records(**request)
        records.extend(page["records"])
        token = page.get("nextToken")
        if not token:
            return records
        request["nextToken"] = token
    raise AssertionError(f"a search still had a nextToken after {_MAX_PAGES} pages")


def _keys(records: list[dict]) -> set[str]:
    return {json.dumps(r["identifier"], sort_keys=True) for r in records}


def _between(label: str, got: set[str], before: set[str], after: set[str]) -> None:
    """``got`` holds every record both reads of its equivalent filter agree on, and nothing else."""
    missing = (before & after) - got
    assert not missing, f"{label} lacks {len(missing)} record(s) its equivalent filter returned twice"
    extra = got - (before | after)
    assert not extra, f"{label} returned {len(extra)} record(s) its equivalent filter never returned"


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with. An unexpected success raises, naming it."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(
        f"expected the search to be refused, but it returned {len(result['records'])} record(s)"
    )


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """An $or of 10 conditions and an $in of 25 values filter like their smaller equivalents,
    while 11 conditions or 26 values are refused with a ValidationException naming the bound.
    """
    ad = ctx.client("agent-discovery", region=_REGION)

    everything = _search_all(ad)
    types = sorted({r["recordType"] for r in everything})
    assert len(types) >= 2, f"the unfiltered search holds records of {len(types)} type(s), expected at least 2"
    pair = types[: min(2, len(types) - 1)]

    narrow = {"recordType": {"$in": pair}}
    narrow_before = _search_all(ad, narrow)
    assert narrow_before, f"recordType $in {pair!r} returned no records to compare against"

    ten = [{"recordType": {"$eq": t}} for t in pair]
    ten += [{"domain": {"$eq": _absent_domain(i)}} for i in range(10 - len(ten))]
    wide = _search_all(ad, {"$or": ten})
    outside = sorted({r["recordType"] for r in wide} - set(pair))
    assert not outside, f"an $or of 10 conditions on types {pair!r} also returned types {outside!r}"
    _between("an $or of 10 conditions", _keys(wide), _keys(narrow_before), _keys(_search_all(ad, narrow)))

    eleven = ten + [{"domain": {"$eq": _absent_domain(10)}}]
    got = _refusal(lambda: ad.search_public_records(filters={"$or": eleven}, maxResults=100))
    assert got == ("ValidationException", "$or takes an array of 1-10 objects."), (
        f"an $or of 11 conditions was refused with {got!r}"
    )

    live_domain = next((r["domain"] for r in narrow_before if r.get("domain")), None)
    assert live_domain, f"no record of types {pair!r} carries a domain"
    single = {"domain": {"$eq": live_domain}}
    single_before = _search_all(ad, single)
    assert single_before, "a domain $eq filter on a domain a record carries returned nothing"
    unmatched = _keys(everything) - _keys(single_before)
    assert unmatched, "a domain $eq filter returned every record of the unfiltered search"

    values = [live_domain] + [_absent_domain(i) for i in range(24)]
    at_limit = _search_all(ad, {"domain": {"$in": values}})
    _between("a domain $in of 25 values", _keys(at_limit), _keys(single_before), _keys(_search_all(ad, single)))

    over = values + [_absent_domain(24)]
    got = _refusal(lambda: ad.search_public_records(filters={"domain": {"$in": over}}, maxResults=100))
    assert got == ("ValidationException", "$in on 'domain' takes an array of 1-25 values."), (
        f"a domain $in of 26 values was refused with {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
