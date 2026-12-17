"""list-platform-versions-small-pages-partition-the-unpaged-listing."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "list-platform-versions-small-pages-partition-the-unpaged-listing"
GROUP = "pagination"
SERVICES = ["elasticbeanstalk"]

_OWNER = "AWSElasticBeanstalk"


def _owner_filter():
    return [{"Type": "PlatformOwner", "Operator": "=", "Values": [_OWNER]}]


def _walk(eb, filters, max_records=None, page_cap=40):
    """Every page of one filtered listing, following NextToken; each page as its summaries."""
    pages, token = [], None
    while True:
        req = {"Filters": filters}
        if max_records is not None:
            req["MaxRecords"] = max_records
        if token:
            req["NextToken"] = token
        resp = eb.list_platform_versions(**req)
        pages.append(resp["PlatformSummaryList"])
        token = resp.get("NextToken")
        if not token:
            return pages
        if len(pages) >= page_cap:
            raise AssertionError(f"listing still returned a NextToken after {page_cap} pages")


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Paging the AWS-owned platform versions with a small MaxRecords yields pages no larger than
    MaxRecords whose concatenation is the unpaged listing, with no version twice.

    Reference: https://docs.aws.amazon.com/elasticbeanstalk/latest/api/API_ListPlatformVersions.html
    """
    eb = ctx.client("elasticbeanstalk")

    chosen = _owner_filter()
    unpaged = [p["PlatformArn"] for page in _walk(eb, chosen) for p in page]
    assert len(unpaged) >= 3, f"the AWS-owned listing holds only {len(unpaged)} platform version(s)"

    assert len(set(unpaged)) == len(unpaged), (
        f"the unpaged listing names a version twice: {len(unpaged)} rows, {len(set(unpaged))} distinct"
    )
    size = max(2, -(-len(unpaged) // 10))
    assert size < len(unpaged), f"page size {size} would not split {len(unpaged)} versions"

    pages = _walk(eb, chosen, max_records=size)
    sizes = [len(p) for p in pages]
    assert len(pages) >= 2, f"MaxRecords={size} over {len(unpaged)} versions returned one page"
    assert all(n <= size for n in sizes), f"a page exceeded MaxRecords={size}: sizes {sizes!r}"
    joined = [s["PlatformArn"] for p in pages for s in p]
    assert len(set(joined)) == len(joined), (
        f"paging returned a version twice: {len(joined)} rows, {len(set(joined))} distinct"
    )
    assert sorted(joined) == sorted(unpaged), (
        f"paged rows differ from the unpaged listing: {len(set(joined) - set(unpaged))} only paged, "
        f"{len(set(unpaged) - set(joined))} only unpaged"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
