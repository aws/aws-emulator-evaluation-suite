"""cache-parameter-group-pages-hold-each-group-once."""
from __future__ import annotations

import math
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cache-parameter-group-pages-hold-each-group-once"
GROUP = "parameter-group"
SERVICES = ["elasticache"]

_PAGE = 20  # the documented minimum page size for this listing
_OWN = _PAGE + 1  # one more than a page, so the created groups alone need a second page


def _drop_group(ec, name):
    def undo() -> None:
        try:
            ec.delete_cache_parameter_group(CacheParameterGroupName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "CacheParameterGroupNotFound":
                raise
    return undo


def _walk(ec, page_size):
    """Every page of the listing at ``page_size``, following Marker by hand until none is returned."""
    pages, marker = [], None
    while True:
        kwargs = {"MaxRecords": page_size}
        if marker:
            kwargs["Marker"] = marker
        resp = ec.describe_cache_parameter_groups(**kwargs)
        pages.append([g["CacheParameterGroupName"] for g in resp["CacheParameterGroups"]])
        marker = resp.get("Marker")
        if not marker:
            return pages
        if len(pages) > 50:
            raise AssertionError(f"the listing kept issuing a Marker after {len(pages)} pages")


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeCacheParameterGroups paged at MaxRecords 20 over more groups than fit a page issues a
    Marker, fills every page but the last, names no group twice, holds each newly created group
    exactly once, and walks the same set of names as the 100-record listing."""
    ec = ctx.client("elasticache")
    own = []
    for i in range(_OWN):
        name = ctx.unique_name(f"sim2real-pgpage{i}-")
        ec.create_cache_parameter_group(
            CacheParameterGroupName=name, CacheParameterGroupFamily="redis7",
            Description=f"paging member {i}", Tags=[{"Key": "sim2real", "Value": CHECK}],
        )
        ctx.on_cleanup(_drop_group(ec, name))
        own.append(name)

    deadline = time.monotonic() + 60
    while True:
        small = _walk(ec, _PAGE)
        flat = [n for page in small for n in page]
        if all(n in flat for n in own):
            break
        if time.monotonic() > deadline:
            missing = [n for n in own if n not in flat]
            raise AssertionError(f"{len(missing)} created group(s) never appeared in the paged listing")
        time.sleep(2)

    assert len(small) >= 2, f"{len(flat)} groups came back in one page of MaxRecords {_PAGE}"
    sizes = [len(p) for p in small]
    assert all(s == _PAGE for s in sizes[:-1]) and 1 <= sizes[-1] <= _PAGE, (
        f"pages at MaxRecords {_PAGE} had sizes {sizes!r}"
    )
    assert len(small) == math.ceil(len(flat) / _PAGE), (
        f"{len(flat)} groups came back in {len(small)} pages of at most {_PAGE}"
    )
    repeated = sorted({n for n in flat if flat.count(n) > 1})
    assert repeated == [], f"the paged listing named {len(repeated)} group(s) twice"
    assert [flat.count(n) for n in own] == [1] * _OWN, (
        f"the created groups appeared {[flat.count(n) for n in own]!r} times in the paged listing"
    )

    large = [n for page in _walk(ec, 100) for n in page]
    assert [large.count(n) for n in own] == [1] * _OWN, (
        f"the created groups appeared {[large.count(n) for n in own]!r} times at MaxRecords 100"
    )
    assert set(large) == set(flat), (
        f"the two page sizes walked different names: {len(set(flat) - set(large))} only at "
        f"MaxRecords {_PAGE}, {len(set(large) - set(flat))} only at MaxRecords 100"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
