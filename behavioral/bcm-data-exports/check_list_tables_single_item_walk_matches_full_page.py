"""list-tables-single-item-walk-matches-full-page."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "list-tables-single-item-walk-matches-full-page"
GROUP = "pagination"
SERVICES = ["bcm-data-exports"]

# The largest MaxResults the model allows for ListTables.
_WIDEST_PAGE = 300


def _names(page):
    return [t["TableName"] for t in page["Tables"]]


def _walk(bdx, size, bound):
    """Table names from following NextToken at MaxResults=size until a page carries none."""
    seen, token = [], None
    for _ in range(bound):
        req = {"MaxResults": size}
        if token:
            req["NextToken"] = token
        page = bdx.list_tables(**req)
        got = _names(page)
        assert len(got) <= size, f"a MaxResults={size} page held {len(got)} tables: {got!r}"
        seen.extend(got)
        token = page.get("NextToken")
        if not token:
            return seen
    raise AssertionError(f"ListTables still issued a NextToken after {bound} pages of {size}")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Following ListTables NextToken one table per page ends on a page without a token and
    visits every table the widest pages list exactly once.
    """
    bdx = ctx.client("bcm-data-exports")

    full = _walk(bdx, _WIDEST_PAGE, 5)
    assert len(full) >= 2, f"the full listing held {len(full)} table(s): {full!r}"
    assert len(set(full)) == len(full), f"the full listing repeated a table: {full!r}"

    walked = _walk(bdx, 1, 2 * len(full) + 2)
    repeated = sorted({n for n in walked if walked.count(n) > 1})
    assert not repeated, f"the single-table walk repeated {repeated!r}"
    lost = sorted(set(full) - set(walked))
    assert not lost, f"the single-table walk never reached {lost!r}"
    extra = sorted(set(walked) - set(full))
    assert not extra, f"the single-table walk reached {extra!r}, absent from the widest pages"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
