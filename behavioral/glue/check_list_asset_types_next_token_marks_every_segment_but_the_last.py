"""list-asset-types-next-token-marks-every-segment-but-the-last."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "list-asset-types-next-token-marks-every-segment-but-the-last"
GROUP = "business-context"
SERVICES = ["glue"]

# Two asset types AWS defines in every Data Catalog, so a one-item walk has at least two segments.
_BUILT_IN = {"amazon::ReferenceLink", "amazon.glue::Table"}


def _walk(glue, size: int, limit: int):
    """Pages of ListAssetTypes, each requested at ``size`` items, failing past ``limit`` pages."""
    pages = []
    kwargs = {"MaxResults": size}
    for _ in range(limit):
        page = glue.list_asset_types(**kwargs)
        pages.append(page)
        token = page.get("NextToken")
        if not token:
            return pages
        kwargs = {"MaxResults": size, "NextToken": token}
    raise AssertionError(
        f"ListAssetTypes at MaxResults={size} still answered a NextToken after {limit} segments, "
        f"listing {sorted(_ids(pages))!r}"
    )


def _ids(pages) -> list[str]:
    return [item["Id"] for page in pages for item in page["Items"]]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListAssetTypes answers a NextToken on every segment that is not the last and none on the
    last: a full one-item segment carries a token even when it holds the final type, the walk
    ends on one empty segment, and it lists the same types as whole pages.

    Reference: https://docs.aws.amazon.com/glue/latest/webapi/API_ListAssetTypes.html
    """
    glue = ctx.client("glue")

    whole = _walk(glue, 100, 25)
    reference = _ids(whole)
    missing = _BUILT_IN - set(reference)
    assert not missing, f"the listing of {len(reference)} types lacks {sorted(missing)!r}"
    assert len(reference) == len(set(reference)), f"the listing repeats ids: {sorted(reference)!r}"
    assert len(whole[-1]["Items"]) < 100, "the final MaxResults=100 segment was full yet held no token"

    split = _walk(glue, 1, len(reference) + 2)
    assert len(split) == len(reference) + 1, (
        f"a MaxResults=1 walk took {len(split)} segments for a listing of {len(reference)} types"
    )
    for index, page in enumerate(split[:-1]):
        assert len(page["Items"]) == 1, f"segment {index} held {len(page['Items'])} items, expected 1"
        assert page.get("NextToken"), (
            f"segment {index} of {len(split)} carried no NextToken although it is not the last"
        )
    assert split[-1]["Items"] == [], (
        f"the segment after the final type held {len(split[-1]['Items'])} items, expected none"
    )

    walked = _ids(split)
    assert len(walked) == len(set(walked)), f"the one-item walk repeated ids: {sorted(walked)!r}"
    assert sorted(walked) == sorted(reference), (
        f"the one-item walk listed {len(walked)} types and whole pages {len(reference)}; "
        f"only in one: {sorted(set(walked) ^ set(reference))!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
