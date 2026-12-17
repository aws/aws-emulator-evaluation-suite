"""public-ipv4-pools-unissued-next-token-rejected."""
from __future__ import annotations

import base64
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "public-ipv4-pools-unissued-next-token-rejected"
GROUP = "pagination"
SERVICES = ["ec2"]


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


def _refusal(call):
    """``(code, message)`` of the refused call; a call that succeeds raises instead."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _listed(ec2, flt, want):
    """The filtered pool ids, re-read until they equal ``want``."""
    deadline = time.monotonic() + 60
    while True:
        ids = {p["PoolId"] for p in ec2.describe_public_ipv4_pools(Filters=flt)["PublicIpv4Pools"]}
        if ids == want:
            return ids
        if time.monotonic() > deadline:
            raise AssertionError(f"filtered listing settled on {sorted(ids)!r}, want {sorted(want)!r}")
        time.sleep(2)


def _walk(ec2, flt, token, *, stop_at_first):
    """Follow MaxResults=1 pages from ``token``; return the pool ids seen and the token after them."""
    seen = []
    for _ in range(12):
        kwargs = {"Filters": flt, "MaxResults": 1}
        if token:
            kwargs["NextToken"] = token
        page = ec2.describe_public_ipv4_pools(**kwargs)
        items = [p["PoolId"] for p in page["PublicIpv4Pools"]]
        assert len(items) <= 1, f"a MaxResults=1 page held {items!r}"
        seen.extend(items)
        token = page.get("NextToken")
        if not token or (stop_at_first and seen):
            return seen, token
    raise AssertionError(f"still paging after 12 MaxResults=1 pages; seen {seen!r}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DescribePublicIpv4Pools refuses a NextToken it never issued with InvalidNextToken, while
    the token it did issue for the same filter still returns the next page.
    """
    ec2 = ctx.client("ec2")
    marker = ctx.unique_name("sim2real-ipv4pool-token-")
    flt = [{"Name": "tag:sim2real", "Values": [marker]}]

    pools = set()
    for _ in range(2):
        pool_id = ec2.create_public_ipv4_pool(
            TagSpecifications=[
                {"ResourceType": "ipv4pool-ec2", "Tags": [{"Key": "sim2real", "Value": marker}]}
            ]
        )["PoolId"]
        ctx.on_cleanup(
            _teardown(lambda pid=pool_id: _delete_pool(ec2, pid), "InvalidPublicIpv4PoolID.NotFound")
        )
        assert re.fullmatch(r"ipv4pool-ec2-[0-9a-f]+", pool_id), f"PoolId has the form {pool_id[:13]!r}..."
        pools.add(pool_id)
    _listed(ec2, flt, pools)

    # A page may hold fewer items than MaxResults, none included: walk to the first non-empty one.
    first_ids, issued = _walk(ec2, flt, None, stop_at_first=True)
    assert len(first_ids) == 1, f"the first non-empty MaxResults=1 page held {first_ids!r}"
    assert isinstance(issued, str) and issued, f"no NextToken followed the first of two pools: {first_ids!r}"
    assert re.fullmatch(r"\S+", issued), "the issued NextToken holds whitespace"

    unissued = base64.b64encode(f"{marker}-cursor".encode()).decode()
    assert unissued != issued, "the made-up token equals the issued one"
    code, message = _refusal(
        lambda: ec2.describe_public_ipv4_pools(Filters=flt, MaxResults=1, NextToken=unissued)
    )
    assert (code, message) == ("InvalidNextToken", f"Next token '{unissued}' is invalid"), (
        f"an unissued NextToken was answered {(code, message)!r}"
    )

    rest_ids, _ = _walk(ec2, flt, issued, stop_at_first=False)
    assert len(rest_ids) == 1, f"the pages after the issued token held {rest_ids!r}"
    assert set(first_ids + rest_ids) == pools, (
        f"the pages held {first_ids + rest_ids!r}, the created pools are {sorted(pools)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
