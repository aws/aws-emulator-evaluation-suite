"""search-pages-resume-where-the-previous-page-ended."""
from __future__ import annotations

import json

from behavioral_harness import tags

CHECK = 'search-pages-resume-where-the-previous-page-ended'
GROUP = 'pagination'
SERVICES = ['agent-discovery']

# AWS serves this API from us-east-1 among the commercial Regions this runs in.
_REGION = "us-east-1"
_PAGE = 5


def _key(record: dict) -> str:
    """A record's identity: its identifier union, serialized stably."""
    return json.dumps(record["identifier"], sort_keys=True)


def _page_of_ten(ad) -> set[str]:
    """The identifiers of one unfiltered page of ten, each distinct."""
    records = ad.search_public_records(maxResults=2 * _PAGE)["records"]
    assert len(records) == 2 * _PAGE, (
        f"an unfiltered search with maxResults={2 * _PAGE} returned {len(records)} records, "
        f"expected a full page of {2 * _PAGE}"
    )
    keys = [_key(r) for r in records]
    assert len(set(keys)) == len(keys), (
        f"one page of {len(keys)} records repeats an identifier: {len(set(keys))} distinct"
    )
    return set(keys)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """Two pages of five, the second fetched with the first's nextToken, hold the records one page
    of ten returns, with none repeated: the token continues the same result set.
    """
    ad = ctx.client("agent-discovery", region=_REGION)

    before = _page_of_ten(ad)

    first = ad.search_public_records(maxResults=_PAGE)
    assert len(first["records"]) == _PAGE, (
        f"maxResults={_PAGE} returned {len(first['records'])} records, expected {_PAGE}"
    )
    token = first.get("nextToken")
    assert isinstance(token, str) and 1 <= len(token) <= 2048, (
        f"a full first page carried nextToken of type {type(token).__name__}, "
        "expected a 1-2048 character string"
    )

    second = ad.search_public_records(maxResults=_PAGE, nextToken=token)
    assert len(second["records"]) == _PAGE, (
        f"the page after the token returned {len(second['records'])} records, expected {_PAGE}"
    )

    after = _page_of_ten(ad)

    first_keys = {_key(r) for r in first["records"]}
    second_keys = {_key(r) for r in second["records"]}
    overlap = first_keys & second_keys
    assert not overlap, f"the second page repeats {len(overlap)} record(s) of the first"

    # The index is live: the two pages must hold every record both pages of ten agree on, and
    # nothing that neither returned.
    paged = first_keys | second_keys
    stable, seen = before & after, before | after
    assert stable <= paged, (
        f"{len(stable - paged)} record(s) on both pages of {2 * _PAGE} are on neither page of {_PAGE}"
    )
    assert paged <= seen, (
        f"two pages of {_PAGE} hold {len(paged - seen)} record(s) that no page of {2 * _PAGE} returned"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
