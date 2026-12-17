"""public-ipv4-pools-single-item-pages-rebuild-the-unpaged-listing."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "public-ipv4-pools-single-item-pages-rebuild-the-unpaged-listing"
GROUP = "pagination"
SERVICES = ["ec2"]

_POOLS = 3
_PAGE_LIMIT = 12


def _teardown(undo, *not_found):
    """Run ``undo``; only the resource's own not-found codes count as already gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _delete_pool(ec2, pool_id):
    """Delete a pool; a delete answering false has not removed it."""
    answer = ec2.delete_public_ipv4_pool(PoolId=pool_id)
    if answer.get("ReturnValue") is not True:
        raise AssertionError(f"DeletePublicIpv4Pool answered {answer.get('ReturnValue')!r}")


def _until(read, done, *, budget_s=60.0):
    """Re-read until ``done(value)``; raise with the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"condition not reached in {budget_s}s; last read {value!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribePublicIpv4Pools at MaxResults=1, followed token by token, yields each tagged pool
    exactly once, and the pages joined equal the single unpaged answer for the same filter.
    """
    ec2 = ctx.client("ec2")
    marker = ctx.unique_name("sim2real-ipv4pool-page-")
    by_marker = [{"Name": "tag:sim2real", "Values": [marker]}]

    created = []
    for _ in range(_POOLS):
        pool_id = ec2.create_public_ipv4_pool(
            TagSpecifications=[
                {"ResourceType": "ipv4pool-ec2", "Tags": [{"Key": "sim2real", "Value": marker}]}
            ]
        )["PoolId"]
        ctx.on_cleanup(
            _teardown(
                lambda pid=pool_id: _delete_pool(ec2, pid),
                "InvalidPublicIpv4PoolID.NotFound",
            )
        )
        assert re.fullmatch(r"ipv4pool-ec2-[0-9a-f]+", pool_id), f"PoolId has the form {pool_id[:13]!r}..."
        created.append(pool_id)
    assert len(set(created)) == _POOLS, f"three creates returned ids {created!r}"

    unpaged = _until(
        lambda: [p["PoolId"] for p in ec2.describe_public_ipv4_pools(Filters=by_marker)["PublicIpv4Pools"]],
        lambda ids: set(ids) == set(created),
    )
    assert sorted(unpaged) == sorted(created), (
        f"the unpaged filtered listing held {sorted(unpaged)!r}, created {sorted(created)!r}"
    )

    joined = []
    page_sizes = []
    token = None
    for _ in range(_PAGE_LIMIT):
        kwargs = {"Filters": by_marker, "MaxResults": 1}
        if token:
            kwargs["NextToken"] = token
        page = ec2.describe_public_ipv4_pools(**kwargs)
        items = [p["PoolId"] for p in page["PublicIpv4Pools"]]
        page_sizes.append(len(items))
        joined.extend(items)
        token = page.get("NextToken")
        if not token:
            break
    else:
        raise AssertionError(
            f"paging at MaxResults=1 still returned a NextToken after {_PAGE_LIMIT} pages; "
            f"page sizes {page_sizes!r}"
        )

    assert all(size <= 1 for size in page_sizes), (
        f"a MaxResults=1 page returned more than one pool: page sizes {page_sizes!r}"
    )
    assert len(joined) == len(set(joined)), f"a pool appeared on two pages: {joined!r}"
    assert sorted(joined) == sorted(unpaged), (
        f"the joined pages held {sorted(joined)!r}, the unpaged listing {sorted(unpaged)!r}"
    )
    assert page_sizes.count(1) == _POOLS, (
        f"expected {_POOLS} one-item pages, got page sizes {page_sizes!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
