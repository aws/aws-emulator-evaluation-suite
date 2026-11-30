"""usage-plans-small-page-walk-matches-unpaged-walk."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "usage-plans-small-page-walk-matches-unpaged-walk"
GROUP = "pagination"
SERVICES = ["apigateway"]

_PLANS = 5
_PAGE = 2


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes mean it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _walk(ag, limit=None) -> list:
    """Every page of GetUsagePlans as a list of id lists, following position to the end."""
    pages = []
    position = None
    for _ in range(200):
        kwargs = {}
        if limit is not None:
            kwargs["limit"] = limit
        if position:
            kwargs["position"] = position
        resp = ag.get_usage_plans(**kwargs)
        pages.append([plan["id"] for plan in resp.get("items", [])])
        position = resp.get("position")
        if not position:
            return pages
    raise AssertionError(f"GetUsagePlans kept returning a position after {len(pages)} pages")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Walking GetUsagePlans two at a time yields exactly the plans a walk at the default page
    size yields, each page within the limit and no plan on two pages.
    """
    ag = ctx.client("apigateway")
    own = set()
    for n in range(_PLANS):
        plan_id = ag.create_usage_plan(
            name=ctx.unique_name(f"sim2real-planpage-{n}-"),
            description="sim2real paging subject",
            throttle={"burstLimit": 10, "rateLimit": 5.0},
            tags={"sim2real": CHECK},
        )["id"]
        ctx.on_cleanup(_teardown(lambda pid=plan_id: ag.delete_usage_plan(usagePlanId=pid), "NotFoundException"))
        own.add(plan_id)

    # The listing may trail the creates; wait until the unpaged walk shows all of them.
    deadline = time.monotonic() + 90
    while True:
        unpaged = [pid for page in _walk(ag) for pid in page]
        if own <= set(unpaged):
            break
        assert time.monotonic() < deadline, (
            f"the unpaged walk still lacks {len(own - set(unpaged))} of {_PLANS} created plans after 90s"
        )
        time.sleep(3)

    paged_pages = _walk(ag, limit=_PAGE)
    oversized = [len(page) for page in paged_pages if len(page) > _PAGE]
    assert not oversized, f"limit={_PAGE} returned pages of sizes {oversized}"
    paged = [pid for page in paged_pages for pid in page]

    paged_own = [pid for pid in paged if pid in own]
    unpaged_own = [pid for pid in unpaged if pid in own]
    assert len(paged_own) == len(set(paged_own)), (
        f"the limit={_PAGE} walk listed a created plan twice: {len(paged_own)} entries for {len(set(paged_own))} plans"
    )
    assert set(paged_own) == own, (
        f"the limit={_PAGE} walk found {len(set(paged_own))} of the {_PLANS} created plans"
    )
    assert len(unpaged_own) == _PLANS, f"the unpaged walk listed {len(unpaged_own)} entries for {_PLANS} plans"
    assert sorted(paged_own) == sorted(unpaged_own), (
        "the created plans the limit-2 walk returned differ from those of the unpaged walk"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
