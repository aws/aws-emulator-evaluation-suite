"""describe-users-small-pages-concatenate-to-the-unpaged-list."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-users-small-pages-concatenate-to-the-unpaged-list"
GROUP = "pagination"
SERVICES = ["elasticache"]

_PAGE = 2
_OWN = 3


def _remove_user(ec, user_id: str, budget_s: float) -> None:
    """Delete one user once it settles, then read until it is gone; anything else raises."""
    deadline = time.monotonic() + budget_s
    delay = 1.0
    while True:
        try:
            ec.delete_user(UserId=user_id)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "UserNotFound":
                return
            if code != "InvalidUserState" or time.monotonic() > deadline:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    while True:
        try:
            ec.describe_users(UserId=user_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "UserNotFound":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"user {user_id!r} still listed {budget_s}s after its delete")
        time.sleep(2.0)


def _walk(ec, **kwargs) -> list[list[dict]]:
    """Every page DescribeUsers returns, following Marker until a page carries none."""
    pages = []
    marker = None
    for _ in range(200):
        args = dict(kwargs)
        if marker:
            args["Marker"] = marker
        resp = ec.describe_users(**args)
        pages.append(resp)
        marker = resp.get("Marker")
        if not marker:
            return pages
    raise AssertionError("DescribeUsers kept returning a Marker after 200 pages")


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeUsers walked two records at a time returns every user the unpaged listing does,
    each exactly once, with a Marker on every page but the last and no page over MaxRecords."""
    ec = ctx.client("elasticache")
    left = ctx.time_left()
    budget_s = min(300.0, left / 4) if left is not None else 300.0

    own = []
    for i in range(_OWN):
        user_id = ctx.unique_name(f"sim2real-pg{i}-")
        created = ec.create_user(
            UserId=user_id,
            UserName=user_id,
            Engine="redis",
            AccessString="on ~* -@all +get",
            NoPasswordRequired=True,
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )
        ctx.on_cleanup(lambda uid=user_id: _remove_user(ec, uid, budget_s))
        assert created["UserId"] == user_id, f"CreateUser answered UserId {created['UserId']!r}"
        own.append(user_id)

    unpaged = _walk(ec)
    unpaged_ids = [u["UserId"] for page in unpaged for u in page["Users"]]
    assert set(own) <= set(unpaged_ids), (
        f"the unpaged listing lacks {sorted(set(own) - set(unpaged_ids))!r}"
    )

    paged = _walk(ec, MaxRecords=_PAGE)
    sizes = [len(page["Users"]) for page in paged]
    expected_pages = -(-len(unpaged_ids) // _PAGE)
    assert len(paged) == expected_pages, (
        f"MaxRecords={_PAGE} over {len(unpaged_ids)} users gave {len(paged)} pages, expected "
        f"{expected_pages}; page sizes {sizes!r}"
    )
    assert all(size == _PAGE for size in sizes[:-1]), (
        f"a page before the last held other than MaxRecords={_PAGE} users: {sizes!r}"
    )
    assert 1 <= sizes[-1] <= _PAGE, f"the last page held {sizes[-1]} users, expected 1 to {_PAGE}"
    assert all(page.get("Marker") for page in paged[:-1]), (
        f"a page before the last carried no Marker; page sizes {sizes!r}"
    )
    paged_ids = [u["UserId"] for page in paged for u in page["Users"]]
    repeated = sorted({uid for uid in paged_ids if paged_ids.count(uid) > 1})
    assert repeated == [], f"the paged walk returned {len(repeated)} user id(s) twice"
    assert set(paged_ids) == set(unpaged_ids), (
        f"the paged walk lacks {sorted(set(unpaged_ids) - set(paged_ids))!r} and adds "
        f"{sorted(set(paged_ids) - set(unpaged_ids))!r} against the unpaged listing"
    )

    unpaged_own = {u["UserId"]: u for page in unpaged for u in page["Users"] if u["UserId"] in own}
    paged_own = {u["UserId"]: u for page in paged for u in page["Users"] if u["UserId"] in own}
    for uid in own:
        a, b = unpaged_own[uid], paged_own[uid]
        assert (b["UserName"], b["Engine"], b["AccessString"]) == (
            a["UserName"], a["Engine"], a["AccessString"]
        ), f"user {uid!r} differs between walks: {b!r} vs {a!r}"
        assert b["Authentication"]["Type"] == "no-password", (
            f"user {uid!r} authentication {b['Authentication']!r}, expected no-password"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
