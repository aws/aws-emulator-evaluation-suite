"""search-omits-next-token-once-results-run-out."""
from __future__ import annotations

import json

from behavioral_harness import tags

CHECK = 'search-omits-next-token-once-results-run-out'
GROUP = 'pagination'
SERVICES = ['agent-discovery']

# Among the commercial Regions this runs in, only us-east-1 serves this API.
_REGION = "us-east-1"
_PAGE_CAP = 50


def _ident(record: dict) -> str:
    return json.dumps(record["identifier"], sort_keys=True)


def _walk(ctx, ad, request: dict) -> list[dict]:
    """Each page of one search, in order, following nextToken until a page carries none."""
    pages: list[dict] = []
    req = dict(request)
    while len(pages) < _PAGE_CAP and (ctx.time_left() or 900.0) > 20:
        page = ad.search_public_records(**req)
        pages.append(page)
        if "nextToken" not in page:
            return pages
        token = page["nextToken"]
        assert isinstance(token, str) and token, f"page {len(pages)} of a search {request!r} carried nextToken {token!r}"
        req["nextToken"] = token
    raise AssertionError(f"a search {request!r} still carried a nextToken after {len(pages)} page(s)")


def _smallest_type(ctx, ad) -> tuple[str, int]:
    """The record type held by the fewest records, among types with 3 to 99 records."""
    counts: dict[str, int] = {}
    for page in _walk(ctx, ad, {"maxResults": 100}):
        for rec in page["records"]:
            counts[rec["recordType"]] = counts.get(rec["recordType"], 0) + 1
    usable = sorted((n, t) for t, n in counts.items() if 3 <= n <= 99)
    assert usable, f"no record type holds 3 to 99 records; the index holds {counts!r}"
    return usable[0][1], usable[0][0]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """A search whose results fit its page, and the last page of a search walked in smaller pages,
    answer with no nextToken member at all, while every earlier page carries one.
    """
    ad = ctx.client("agent-discovery", region=_REGION)
    rtype, _ = _smallest_type(ctx, ad)
    by_type = {"recordType": {"$eq": rtype}}

    whole = ad.search_public_records(filters=by_type, maxResults=100)
    assert "nextToken" not in whole, (
        f"a search for type {rtype!r} returning {len(whole['records'])} of at most 100 records "
        f"carried nextToken {whole.get('nextToken')!r}"
    )
    size = len(whole["records"])
    assert size >= 3, f"a search for type {rtype!r} returned {size} record(s), expected at least 3"

    step = size - 1
    pages = _walk(ctx, ad, {"filters": by_type, "maxResults": step})
    assert len(pages) >= 2, (
        f"{size} records of type {rtype!r} read {step} at a time came back in {len(pages)} page(s)"
    )
    for i, page in enumerate(pages[:-1]):
        token = page["nextToken"]
        assert isinstance(token, str) and token, f"page {i + 1} carried nextToken {token!r}"
        assert len(page["records"]) <= step, (
            f"page {i + 1} held {len(page['records'])} records for maxResults={step}"
        )
    last = pages[-1]
    assert "nextToken" not in last, f"the final page carried nextToken {last.get('nextToken')!r}"

    walked = [_ident(r) for page in pages for r in page["records"]]
    assert len(set(walked)) == len(walked), (
        f"{len(walked) - len(set(walked))} record(s) appeared on two pages of the walk"
    )
    after = ad.search_public_records(filters=by_type, maxResults=100)
    assert "nextToken" not in after, f"the repeated one-page search carried nextToken {after.get('nextToken')!r}"
    first_ids = {_ident(r) for r in whole["records"]}
    again_ids = {_ident(r) for r in after["records"]}
    missed = (first_ids & again_ids) - set(walked)
    assert not missed, f"the walk in pages of {step} omitted {len(missed)} record(s) both one-page reads returned"
    stray = set(walked) - (first_ids | again_ids)
    assert not stray, f"the walk returned {len(stray)} record(s) neither one-page read returned"

    nothing = ad.search_public_records(
        filters={"identifier": {"$eq": f"urn:{ctx.unique_name('no-such-record').lower()}"}},
        maxResults=10,
    )
    assert nothing["records"] == [] and "nextToken" not in nothing, (
        f"a search matching no record returned {len(nothing['records'])} record(s) "
        f"and nextToken {nothing.get('nextToken')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
